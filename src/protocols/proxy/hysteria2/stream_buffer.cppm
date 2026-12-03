export module hysteria2.stream_buffer;
import std;

export namespace hysteria2 {
    // Accepted bytes remain at their original addresses until QUIC ACKs them.
    // Ring offsets do not wrap: QUIC limits stream offsets to 62 bits.
    // Storage grows lazily on demand up to Capacity; any older ring still
    // holding un-ACKed accepted bytes is retained until acknowledge() releases it.
    template<std::size_t Capacity=16384>
    class StreamBuffer {
        static_assert(Capacity && Capacity<=1048576);
        struct Retired {
            std::unique_ptr<std::uint8_t[]> data;
            std::size_t cap=0;
            std::uint64_t begin=0,end=0;
        };
        static constexpr std::size_t kMaxRetired=4;

        std::unique_ptr<std::uint8_t[]> data_;
        std::size_t cap_=0;
        std::uint64_t released_=0,active_base_=0,accepted_=0,end_=0;
        std::array<Retired,kMaxRetired> retired_{};
        std::size_t retired_count_=0;

        static constexpr auto index_of(std::uint64_t offset,std::size_t cap) noexcept -> std::size_t {
            return (cap & (cap-1))==0 ? static_cast<std::size_t>(offset & (cap-1)) : static_cast<std::size_t>(offset % cap);
        }
        template<class Byte>
        static auto segments(Byte* ptr,std::size_t cap,std::uint64_t offset,std::size_t len) noexcept
            -> std::array<std::span<Byte>,2> {
            if (!len || !ptr || !cap) return {};
            auto index=index_of(offset,cap);
            auto first=std::min(len,cap-index);
            return {std::span<Byte>(ptr+index,first),std::span<Byte>(ptr,len-first)};
        }
        static auto write_ring(std::uint8_t* ptr,std::size_t cap,std::uint64_t offset,std::span<std::uint8_t const> input) noexcept -> void {
            auto [first,second]=segments(ptr,cap,offset,input.size());
            std::ranges::copy(input.first(first.size()),first.begin());
            std::ranges::copy(input.last(second.size()),second.begin());
        }
        static auto read_ring(std::uint8_t const* ptr,std::size_t cap,std::uint64_t offset,std::span<std::uint8_t> output) noexcept -> void {
            auto [first,second]=segments(ptr,cap,offset,output.size());
            std::ranges::copy(first,output.begin());
            std::ranges::copy(second,output.begin()+static_cast<std::ptrdiff_t>(first.size()));
        }
        static constexpr auto next_capacity(std::size_t needed) noexcept -> std::size_t {
            if constexpr (Capacity<=4096) {
                return Capacity;
            } else {
                for (std::size_t tier : {std::size_t{4096},std::size_t{16384},std::size_t{65536},
                                         std::size_t{262144},std::size_t{1048576}}) {
                    if (tier>=Capacity) return Capacity;
                    if (tier>=needed) return tier;
                }
                return Capacity;
            }
        }
        auto prune_retired() noexcept -> void {
            std::size_t write_idx=0;
            for (std::size_t i=0;i<retired_count_;++i) {
                if (retired_[i].end<=released_) {
                    retired_[i]={};
                } else {
                    if (write_idx!=i) retired_[write_idx]=std::exchange(retired_[i],{});
                    ++write_idx;
                }
            }
            retired_count_=write_idx;
        }
        auto ensure_active(std::size_t incoming) noexcept -> bool {
            auto active_used=static_cast<std::size_t>(end_-active_base_);
            if (data_ && incoming<=cap_-active_used) return true;
            if (data_ && active_base_<accepted_ && retired_count_==kMaxRetired) return false;
            auto target=next_capacity(size()+incoming);
            auto* raw=new (std::nothrow) std::uint8_t[target];
            if (!raw) return false;
            std::unique_ptr<std::uint8_t[]> fresh(raw);
            auto unaccepted=pending();
            if (unaccepted) {
                auto [first,second]=segments(static_cast<std::uint8_t const*>(data_.get()),cap_,accepted_,unaccepted);
                write_ring(fresh.get(),target,accepted_,first);
                if (!second.empty()) write_ring(fresh.get(),target,accepted_+first.size(),second);
            }
            if (data_ && active_base_<accepted_) {
                retired_[retired_count_++]={std::move(data_),cap_,active_base_,accepted_};
            }
            data_=std::move(fresh);
            cap_=target;
            active_base_=accepted_;
            return true;
        }
    public:
        StreamBuffer() noexcept = default;
        StreamBuffer(StreamBuffer const&) = delete;
        auto operator=(StreamBuffer const&) -> StreamBuffer& = delete;
        auto size() const noexcept -> std::size_t { return static_cast<std::size_t>(end_-released_); }
        auto available() const noexcept -> std::size_t { return Capacity-size(); }
        auto pending() const noexcept -> std::size_t { return static_cast<std::size_t>(end_-accepted_); }
        auto offset() const noexcept -> std::uint64_t { return accepted_; }
        auto released() const noexcept -> std::uint64_t { return released_; }
        auto end() const noexcept -> std::uint64_t { return end_; }
        auto append(std::span<std::uint8_t const> input) noexcept -> bool {
            if (input.size()>available() || input.size()>((std::uint64_t{1}<<62)-1)-end_) return false;
            if (input.empty()) return true;
            if (!ensure_active(input.size())) return false;
            write_ring(data_.get(),cap_,end_,input);
            end_+=input.size();
            return true;
        }
        // Empty pending views may still carry the sender's FIN separately.
        auto view() const noexcept -> std::array<std::span<std::uint8_t const>,2> {
            return segments(static_cast<std::uint8_t const*>(data_.get()),cap_,accepted_,pending());
        }
        auto accept(std::size_t size) noexcept -> bool {
            if (size>pending()) return false;
            accepted_+=size; return true;
        }
        auto acknowledge(std::uint64_t offset,std::uint64_t size) noexcept -> bool {
            if (offset!=released_ || size>accepted_-released_) return false;
            released_+=size;
            if (active_base_<released_) active_base_=released_;
            if (retired_count_) prune_retired();
            return true;
        }
        // Receive windows never expose retained references after this call.
        auto pull(std::span<std::uint8_t> output) noexcept -> std::size_t {
            auto total=std::min(output.size(),this->size());
            std::size_t copied=0;
            while (copied<total) {
                auto pos=released_+copied;
                if (pos<active_base_) {
                    std::size_t step=0;
                    for (std::size_t i=0;i<retired_count_;++i) {
                        auto const& r=retired_[i];
                        if (pos>=r.begin && pos<r.end) {
                            step=std::min(total-copied,static_cast<std::size_t>(r.end-pos));
                            read_ring(r.data.get(),r.cap,pos,output.subspan(copied,step));
                            break;
                        }
                    }
                    if (!step) break;
                    copied+=step;
                } else {
                    auto step=total-copied;
                    read_ring(data_.get(),cap_,pos,output.subspan(copied,step));
                    copied+=step;
                }
            }
            released_+=copied;
            if (accepted_<released_) accepted_=released_;
            if (active_base_<released_) active_base_=released_;
            if (retired_count_) prune_retired();
            return copied;
        }
    };
}
