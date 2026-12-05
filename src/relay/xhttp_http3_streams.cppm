module relay:xhttp_http3_streams;
import std;
import containers.flat_id_map;
import http.header;
import http2.headers;
import quic.cid_registry;
import nghttp3;
import ngtcp2;
import capy;

namespace relay::vless_xhttp {
    namespace h3 = ::nghttp3;
    namespace q = ::ngtcp2;
    inline constexpr std::size_t h3_window = 128 * 1024;
    static_assert(std::has_single_bit(h3_window));

    class LazyInputRing {
        std::unique_ptr<std::uint8_t[]> bytes_;
        std::size_t capacity_ = 0, limit_ = h3_window, head_ = 0, size_ = 0;

        auto grow(std::size_t needed) noexcept -> bool {
            auto next = std::min(limit_, std::bit_ceil(std::max<std::size_t>(4096, needed)));
            auto* mem = new (std::nothrow) std::uint8_t[next];
            if (!mem) return false;
            if (size_) {
                auto first = std::min(size_, capacity_ - head_);
                std::memcpy(mem, bytes_.get() + head_, first);
                if (first < size_) std::memcpy(mem + first, bytes_.get(), size_ - first);
            }
            bytes_.reset(mem);
            capacity_ = next;
            head_ = 0;
            return true;
        }
    public:
        explicit LazyInputRing(std::size_t limit = h3_window) noexcept : limit_(limit) {}
        auto size() const noexcept -> std::size_t { return size_; }
        auto capacity() const noexcept -> std::size_t { return capacity_; }
        auto append(std::span<std::uint8_t const> input) noexcept -> bool {
            if (input.empty()) return true;
            if (input.size() > limit_ - size_) return false;
            if (size_ + input.size() > capacity_ && !grow(size_ + input.size())) return false;
            auto end = (head_ + size_) & (capacity_ - 1);
            auto first = std::min(input.size(), capacity_ - end);
            std::memcpy(bytes_.get() + end, input.data(), first);
            if (first < input.size()) std::memcpy(bytes_.get(), input.data() + first, input.size() - first);
            size_ += input.size();
            return true;
        }
        auto peek() const noexcept -> std::span<std::uint8_t const> {
            if (!size_) return {};
            return {bytes_.get() + head_, std::min(size_, capacity_ - head_)};
        }
        auto consume(std::size_t count) noexcept -> bool {
            if (count > size_) return false;
            head_ = (head_ + count) & (capacity_ - 1);
            size_ -= count;
            if (!size_) head_ = 0;
            return true;
        }
        auto discard() noexcept -> void { bytes_.reset(); capacity_ = head_ = size_ = 0; }
    };

    inline auto h3_field(std::string_view key, std::string_view value) noexcept -> h3::nghttp3_nv {
        return {reinterpret_cast<std::uint8_t const*>(key.data()), reinterpret_cast<std::uint8_t const*>(value.data()),
            key.size(), value.size(), h3::nv_flag_none};
    }

    template<class Registry, bool ServerSide, std::size_t Streams>
    class Http3Streams {
        Registry& registry_;
        quic::SessionHandle owner_;
        capy::async_event& event_;
        std::size_t pending_aborts_ = 0;
    public:
        struct Stream {
            LazyInputRing input{h3_window};
            std::vector<http2::Header> headers;
            std::vector<std::uint8_t> output;
            std::size_t header_bytes = 0, acked = 0;
            std::uint16_t status_code = 0;
            bool accepted = false, complete = false, failed = false, closed = false, retired = false, abort = false;
            bool remote_end = false, fin_requested = false, fin_written = false, supplied = false, credited = false;
        };
        containers::FlatIdMap<std::int64_t, Stream> streams;
        bool dead = false, goaway = false;

        Http3Streams(Registry& registry, quic::SessionHandle owner, capy::async_event& event)
            : registry_(registry), owner_(owner), event_(event) {
            streams.reserve(std::min<std::size_t>(Streams, 16));
        }
        static constexpr auto stream_capacity() noexcept -> std::size_t { return Streams; }
        auto changed() noexcept -> void { event_.set(); }
        auto add_connection_id(q::ngtcp2_cid const& cid, q::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return registry_.insert(owner_, std::span(cid.data).first(cid.datalen)) ? 0 : q::err_callback_failure;
        }
        auto remove_connection_id(q::ngtcp2_cid const& cid) noexcept -> int {
            (void)registry_.remove(owner_, std::span(cid.data).first(cid.datalen));
            return 0;
        }
        auto find(std::int64_t id) noexcept -> Stream* {
            auto it = streams.find(id);
            return it == streams.end() ? nullptr : &it->second;
        }
        auto open(std::int64_t id) -> Stream* {
            if (dead || goaway || streams.size() >= Streams) return nullptr;
            auto [stream, inserted] = streams.try_emplace(id);
            return inserted ? &stream->second : nullptr;
        }
        auto fail(Stream& stream) noexcept -> void {
            stream.failed = true;
            if (!stream.closed && !stream.abort) {
                stream.abort = true;
                ++pending_aborts_;
            }
            changed();
        }
        auto take_abort() noexcept -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            if (!pending_aborts_) return {};
            for (auto& [id, stream] : streams) {
                if (std::exchange(stream.abort, false)) {
                    --pending_aborts_;
                    return std::pair{id, std::uint64_t{h3::h3_request_cancelled}};
                }
            }
            pending_aborts_ = 0;
            return {};
        }
        auto begin_headers(std::int64_t id, bool trailers) -> int {
            if constexpr (ServerSide) {
                if (!trailers && !open(id)) return h3::err_callback_failure;
            }
            return 0;
        }
        auto header(std::int64_t id, h3::nghttp3_rcbuf* name, h3::nghttp3_rcbuf* value, bool trailers) -> int {
            auto* stream = find(id);
            if (!stream || stream->failed || stream->retired || trailers) return 0;
            auto key = h3::nghttp3_rcbuf_get_buf(name);
            auto field = h3::nghttp3_rcbuf_get_buf(value);
            auto available = http::max_header_bytes - stream->header_bytes;
            if (stream->complete || stream->headers.size() >= 100 || key.len > available || field.len > available - key.len) {
                fail(*stream);
                return 0;
            }
            stream->header_bytes += key.len + field.len;
            stream->headers.emplace_back(std::string(reinterpret_cast<char const*>(key.base), key.len),
                std::string(reinterpret_cast<char const*>(field.base), field.len));
            return 0;
        }
        auto end_headers(std::int64_t id, bool fin, bool trailers) noexcept -> int {
            if (auto* stream = find(id); stream && !stream->retired) {
                if (!trailers) {
                    stream->complete = true;
                    if constexpr (!ServerSide) {
                        stream->status_code = 0;
                        auto status = std::ranges::find(stream->headers, std::string_view(":status"), [](auto const& x) noexcept -> auto const& { return x.name; });
                        if (status != stream->headers.end()) {
                            std::uint16_t code = 0;
                            auto const& v = status->value;
                            auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), code);
                            if (ec == std::errc{} && end == v.data() + v.size()) stream->status_code = code;
                        }
                    }
                }
                stream->remote_end |= fin;
                changed();
            }
            return 0;
        }
        auto end_stream(std::int64_t id) noexcept -> int { return end_headers(id, true, true); }
        auto data(std::int64_t id, std::span<std::uint8_t const> bytes) noexcept -> int {
            auto* stream = find(id);
            if (!stream) return 0;
            stream->credited = false;
            if (stream->failed || stream->retired) return 0;
            if (!stream->complete || !stream->input.append(bytes)) {
                fail(*stream);
                return 0;
            }
            stream->credited = true;
            changed();
            return 0;
        }
        auto defer_body_credit(std::int64_t id) noexcept -> bool {
            auto* stream = find(id);
            return stream && stream->credited;
        }
        auto data_acked(std::int64_t id, std::uint64_t count) noexcept -> int {
            auto* stream = find(id);
            if (!stream || count > stream->output.size() - stream->acked) return h3::err_callback_failure;
            stream->acked += count;
            if (stream->acked == stream->output.size()) {
                stream->output.clear();
                stream->acked = 0;
                stream->supplied = false;
                changed();
            }
            return 0;
        }
        auto read_data(std::int64_t id, std::span<h3::nghttp3_vec> vectors, std::uint32_t& flags) noexcept -> h3::nghttp3_ssize {
            auto* stream = find(id);
            if (!stream || stream->failed || stream->retired) return h3::err_wouldblock;
            if (stream->fin_requested) flags = h3::data_flag_eof;
            if (stream->supplied || stream->output.empty() || vectors.empty())
                return stream->fin_requested ? 0 : h3::err_wouldblock;
            vectors[0] = {stream->output.data(), stream->output.size()};
            stream->supplied = true;
            return 1;
        }
        auto fin_accepted(std::int64_t id) noexcept -> void {
            if (auto* stream = find(id)) stream->fin_written = true;
            changed();
        }
        auto receive_closed(std::int64_t id, std::uint64_t) noexcept -> void {
            if (auto* stream = find(id); stream && !stream->retired) fail(*stream);
        }
        auto send_closed(std::int64_t id, std::uint64_t code) noexcept -> void { receive_closed(id, code); }
        auto closed(std::int64_t id, std::uint64_t, std::uint64_t) noexcept -> void {
            auto it = streams.find(id);
            if (it == streams.end()) return;
            if (std::exchange(it->second.abort, false) && pending_aborts_) --pending_aborts_;
            if (it->second.retired) streams.erase(it);
            else {
                auto& stream = it->second;
                stream.closed = true;
                stream.failed |= !stream.remote_end;
                stream.output.clear();
            }
            changed();
        }
        auto shutdown(std::int64_t first_unprocessed) noexcept -> int {
            goaway = true;
            if constexpr (!ServerSide)
                for (auto& [id, stream] : streams) if (id >= first_unprocessed && !stream.closed) fail(stream);
            changed();
            return 0;
        }
        auto stopping() noexcept -> void { dead = true; changed(); }
        auto h3_closed() noexcept -> void { stopping(); }
        auto transport_closed() noexcept -> void { stopping(); }
    };
}
