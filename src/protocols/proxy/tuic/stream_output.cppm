// TUIC per-stream QUIC output and receive ring buffers.
export module tuic.stream_output;
import std;

export namespace tuic::detail {
    inline constexpr auto ring_next_capacity(std::size_t needed, std::size_t limit) noexcept -> std::size_t {
        for (std::size_t tier : {std::size_t{1024}, std::size_t{4096}, std::size_t{16384},
                                 std::size_t{32768}, std::size_t{65536}, std::size_t{262144},
                                 std::size_t{1048576}, std::size_t{2097152}}) {
            if (tier >= limit) return limit;
            if (tier >= needed) return tier;
        }
        return limit;
    }

    // Lazy-growing power-of-2 QUIC send ring retaining submitted bytes at stable
    // addresses until QUIC ACKs them, with OOM rollback and 0-RTT rewind support.
    template<std::size_t Capacity>
    class StreamOutput {
        static_assert(Capacity && Capacity <= 2097152);
        static constexpr auto max_offset = (std::uint64_t{1} << 62) - 1;
        static constexpr std::size_t kMaxRetired = 6;

        struct Retired {
            std::unique_ptr<std::uint8_t[]> data;
            std::size_t cap = 0;
            std::uint64_t begin = 0, end = 0;
        };

        std::unique_ptr<std::uint8_t[]> data_;
        std::size_t cap_ = 0;
        std::uint64_t released_ = 0, active_base_ = 0, sent_ = 0, end_ = 0;
        std::array<Retired, kMaxRetired> retired_{};
        std::size_t retired_count_ = 0;

        static constexpr auto index_of(std::uint64_t offset, std::size_t cap) noexcept -> std::size_t {
            return (cap & (cap - 1)) == 0 ? static_cast<std::size_t>(offset & (cap - 1))
                                          : static_cast<std::size_t>(offset % cap);
        }
        template<class Byte>
        static auto segments(Byte* ptr, std::size_t cap, std::uint64_t offset, std::size_t len) noexcept
            -> std::array<std::span<Byte>, 2> {
            if (!len || !ptr || !cap) return {};
            auto index = index_of(offset, cap);
            auto first = std::min(len, cap - index);
            return {std::span<Byte>(ptr + index, first), std::span<Byte>(ptr, len - first)};
        }
        static auto write_ring(std::uint8_t* ptr, std::size_t cap, std::uint64_t offset,
                               std::span<std::uint8_t const> input) noexcept -> void {
            auto [first, second] = segments(ptr, cap, offset, input.size());
            if (!first.empty()) std::memcpy(first.data(), input.data(), first.size());
            if (!second.empty()) std::memcpy(second.data(), input.data() + first.size(), second.size());
        }
        auto prune_retired() noexcept -> void {
            std::size_t out = 0;
            for (std::size_t i = 0; i < retired_count_; ++i) {
                if (retired_[i].end <= released_) {
                    retired_[i] = {};
                } else {
                    if (out != i) retired_[out] = std::exchange(retired_[i], {});
                    ++out;
                }
            }
            retired_count_ = out;
        }
        auto ensure_active(std::size_t incoming) noexcept -> bool {
            auto const active_used = static_cast<std::size_t>(end_ - active_base_);
            if (data_ && incoming <= cap_ - active_used) return true;
            bool const has_in_flight = data_ && sent_ > active_base_;
            if (has_in_flight && retired_count_ == kMaxRetired) return false;
            auto const target = ring_next_capacity(static_cast<std::size_t>(end_ - released_) + incoming, Capacity);
            auto* raw = new (std::nothrow) std::uint8_t[target];
            if (!raw) return false;
            std::unique_ptr<std::uint8_t[]> fresh(raw);
            auto const copy_from = has_in_flight ? sent_ : active_base_;
            auto const copy_len = static_cast<std::size_t>(end_ - copy_from);
            if (copy_len) {
                auto [first, second] = segments(static_cast<std::uint8_t const*>(data_.get()), cap_, copy_from, copy_len);
                write_ring(fresh.get(), target, copy_from, first);
                if (!second.empty()) write_ring(fresh.get(), target, copy_from + first.size(), second);
            }
            if (has_in_flight) {
                retired_[retired_count_++] = {std::move(data_), cap_, active_base_, sent_};
                active_base_ = sent_;
            }
            data_ = std::move(fresh);
            cap_ = target;
            return true;
        }
    public:
        StreamOutput() noexcept = default;
        StreamOutput(StreamOutput const&) = delete;
        auto operator=(StreamOutput const&) -> StreamOutput& = delete;

        [[nodiscard]] auto empty(this StreamOutput const& self) noexcept -> bool { return self.released_ == self.end_; }
        [[nodiscard]] auto pending(this StreamOutput const& self) noexcept -> bool { return self.sent_ != self.end_; }
        [[nodiscard]] auto available_bytes(this StreamOutput const& self) noexcept -> std::size_t {
            auto const used = static_cast<std::size_t>(self.end_ - self.released_);
            auto const cap_rem = used < Capacity ? Capacity - used : std::size_t{0};
            auto const off_rem = self.end_ < max_offset ? max_offset - self.end_ : std::uint64_t{0};
            return static_cast<std::size_t>(std::min<std::uint64_t>(cap_rem, off_rem));
        }
        [[nodiscard]] auto available(this StreamOutput const& self, std::size_t size) noexcept -> bool {
            return size <= self.available_bytes();
        }
        auto append(this StreamOutput& self, std::span<std::uint8_t const> bytes) noexcept -> bool {
            if (!self.available(bytes.size())) return false;
            if (bytes.empty()) return true;
            if (!self.ensure_active(bytes.size())) return false;
            write_ring(self.data_.get(), self.cap_, self.end_, bytes);
            self.end_ += bytes.size();
            return true;
        }
        [[nodiscard]] auto view_reaches_end(this StreamOutput const& self) noexcept -> bool {
            return self.sent_ >= self.active_base_;
        }
        [[nodiscard]] auto view(this StreamOutput const& self) noexcept -> std::array<std::span<std::uint8_t const>, 2> {
            if (!self.pending()) return {};
            if (self.sent_ < self.active_base_) {
                for (std::size_t i = 0; i < self.retired_count_; ++i) {
                    auto const& r = self.retired_[i];
                    if (self.sent_ >= r.begin && self.sent_ < r.end) {
                        return segments(static_cast<std::uint8_t const*>(r.data.get()), r.cap, self.sent_,
                                        static_cast<std::size_t>(r.end - self.sent_));
                    }
                }
                return {};
            }
            return segments(static_cast<std::uint8_t const*>(self.data_.get()), self.cap_, self.sent_,
                            static_cast<std::size_t>(self.end_ - self.sent_));
        }
        auto submit(this StreamOutput& self, std::size_t size) noexcept -> void { self.sent_ += size; }
        [[nodiscard]] auto rewind_for_replay(this StreamOutput& self) noexcept -> bool {
            auto const total = static_cast<std::size_t>(self.end_ - self.released_);
            if (self.retired_count_ && total) {
                auto const target = ring_next_capacity(total, Capacity);
                auto* raw = new (std::nothrow) std::uint8_t[target];
                if (!raw) return false;
                std::unique_ptr<std::uint8_t[]> fresh(raw);
                for (std::size_t i = 0; i < self.retired_count_; ++i) {
                    auto const& r = self.retired_[i];
                    auto const from = std::max(r.begin, self.released_);
                    if (from >= r.end) continue;
                    auto [f, s] = segments(static_cast<std::uint8_t const*>(r.data.get()), r.cap, from,
                                           static_cast<std::size_t>(r.end - from));
                    write_ring(fresh.get(), target, from, f);
                    if (!s.empty()) write_ring(fresh.get(), target, from + f.size(), s);
                }
                auto const active_len = static_cast<std::size_t>(self.end_ - self.active_base_);
                if (active_len && self.data_) {
                    auto [f, s] = segments(static_cast<std::uint8_t const*>(self.data_.get()), self.cap_, self.active_base_, active_len);
                    write_ring(fresh.get(), target, self.active_base_, f);
                    if (!s.empty()) write_ring(fresh.get(), target, self.active_base_ + f.size(), s);
                }
                for (std::size_t i = 0; i < self.retired_count_; ++i) self.retired_[i] = {};
                self.retired_count_ = 0;
                self.data_ = std::move(fresh);
                self.cap_ = target;
                self.active_base_ = self.released_;
            }
            self.sent_ = self.released_;
            return true;
        }
        auto rewind_unsent(this StreamOutput& self) noexcept -> bool { return self.rewind_for_replay(); }
        auto acknowledge(this StreamOutput& self, std::uint64_t offset, std::uint64_t size) noexcept -> bool {
            if (offset != self.released_ || size > self.sent_ - self.released_) return false;
            self.released_ += size;
            if (self.active_base_ < self.released_) self.active_base_ = self.released_;
            if (self.retired_count_) self.prune_retired();
            return true;
        }
    };

    // Lazy-growing power-of-2 FIFO receive ring avoiding O(N) memmove and size-class cliffs.
    template<std::size_t Capacity>
    class StreamRx {
        static_assert(Capacity && Capacity <= 2097152);
        std::unique_ptr<std::uint8_t[]> data_;
        std::size_t cap_ = 0, head_ = 0, size_ = 0;

        static constexpr auto index_of(std::size_t pos, std::size_t cap) noexcept -> std::size_t {
            return (cap & (cap - 1)) == 0 ? (pos & (cap - 1)) : (pos % cap);
        }
        auto linearize_into(std::uint8_t* dst) const noexcept -> void {
            if (!size_) return;
            auto const first = std::min(size_, cap_ - head_);
            std::memcpy(dst, data_.get() + head_, first);
            if (first < size_) std::memcpy(dst + first, data_.get(), size_ - first);
        }
    public:
        StreamRx() noexcept = default;
        StreamRx(StreamRx const&) = delete;
        auto operator=(StreamRx const&) -> StreamRx& = delete;

        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto operator[](std::size_t i) const noexcept -> std::uint8_t {
            return data_[index_of(head_ + i, cap_)];
        }
        auto append(std::span<std::uint8_t const> bytes) noexcept -> bool {
            if (bytes.size() > Capacity - size_) return false;
            if (bytes.empty()) return true;
            if (size_ + bytes.size() > cap_) {
                auto const target = ring_next_capacity(size_ + bytes.size(), Capacity);
                auto* raw = new (std::nothrow) std::uint8_t[target];
                if (!raw) return false;
                linearize_into(raw);
                data_.reset(raw);
                cap_ = target;
                head_ = 0;
            }
            auto const tail = index_of(head_ + size_, cap_);
            auto const first = std::min(bytes.size(), cap_ - tail);
            std::memcpy(data_.get() + tail, bytes.data(), first);
            if (first < bytes.size()) std::memcpy(data_.get(), bytes.data() + first, bytes.size() - first);
            size_ += bytes.size();
            return true;
        }
        auto pull(std::span<std::uint8_t> out) noexcept -> std::size_t {
            auto const n = std::min(out.size(), size_);
            if (!n) return 0;
            auto const first = std::min(n, cap_ - head_);
            std::memcpy(out.data(), data_.get() + head_, first);
            if (first < n) std::memcpy(out.data() + first, data_.get(), n - first);
            head_ = index_of(head_ + n, cap_);
            size_ -= n;
            if (!size_) head_ = 0;
            return n;
        }
        auto consume(std::size_t n) noexcept -> void {
            n = std::min(n, size_);
            head_ = index_of(head_ + n, cap_);
            size_ -= n;
            if (!size_) head_ = 0;
        }
        // Returns a contiguous view of all buffered bytes (zero-copy before first pull).
        [[nodiscard]] auto span() noexcept -> std::span<std::uint8_t const> {
            if (!size_) return {};
            if (head_ + size_ <= cap_) return {data_.get() + head_, size_};
            auto* raw = new (std::nothrow) std::uint8_t[cap_];
            if (!raw) return {};
            linearize_into(raw);
            data_.reset(raw);
            head_ = 0;
            return {data_.get(), size_};
        }
        auto clear() noexcept -> void {
            data_.reset();
            cap_ = head_ = size_ = 0;
        }
    };
}
