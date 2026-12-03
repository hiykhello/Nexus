export module snell.tls_obfs;
import std;
import capy;
import snell.record;

export namespace snell {
    enum class ObfsMode : std::uint8_t { none, http, tls };

    constexpr std::string_view default_tls_obfs_host = "cloudfront.net";
    constexpr std::size_t tls_obfs_client_hello_payload_len = 0x400;
    constexpr std::size_t tls_obfs_record_payload_len = 0x4000;
    constexpr std::size_t tls_obfs_client_hello_payload_offset = 0x8e;
    constexpr std::size_t tls_obfs_client_hello_name_header_len = 9;
    constexpr std::size_t tls_obfs_client_hello_trailer_len = 0x42;
    constexpr std::size_t tls_obfs_server_hello_payload_offset = 0x6b;
    constexpr std::size_t tls_obfs_record_header_len = 5;

    [[nodiscard]] auto parse_obfs_mode(std::string_view name) noexcept -> std::expected<ObfsMode, Error>;
    [[nodiscard]] auto obfs_mode_name(ObfsMode mode) noexcept -> std::string_view;

    // Pure wire-framing helpers matching Surge / sing-snell TLS obfs format.
    [[nodiscard]] auto build_tls_obfs_client_hello(std::string_view host, View payload) -> std::optional<Bytes>;
    [[nodiscard]] auto build_tls_obfs_server_hello(View payload) -> std::optional<Bytes>;
    [[nodiscard]] auto validate_tls_obfs_client_hello_trailer(View trailer) noexcept -> bool;
    auto append_tls_obfs_records(Bytes& out, View payload) -> void;

    // Snell v4/v5 TLS obfuscation stream adapter matching sing-snell obfs_mode="tls".
    // Each connection has one reader and one writer; socket and host outlive the adapter.
    template<class Socket> class TlsObfs {
        Socket& socket_;
        std::string_view host_;
        bool enabled_;
        bool server_;
        bool hello_sent_ = false;
        bool hello_received_ = false;
        bool failed_ = false;
        std::size_t read_remaining_ = 0;
        std::uint16_t expected_host_len_ = 0;
        Bytes hello_payload_;
        std::size_t hello_payload_offset_ = 0;

        static auto read_be16(std::span<std::uint8_t const> b, std::size_t off) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((static_cast<unsigned>(b[off]) << 8) | b[off + 1]);
        }

        static auto read_be24(std::span<std::uint8_t const> b, std::size_t off) noexcept -> std::uint32_t {
            return (static_cast<std::uint32_t>(b[off]) << 16) |
                   (static_cast<std::uint32_t>(b[off + 1]) << 8) |
                   static_cast<std::uint32_t>(b[off + 2]);
        }

        auto fail(std::error_code error = {}) noexcept -> std::error_code {
            failed_ = true;
            hello_payload_.clear();
            hello_payload_offset_ = 0;
            socket_.cancel();
            return error ? error : std::make_error_code(std::errc::protocol_error);
        }

        auto write_all(View wire) -> capy::task<std::error_code> {
            std::size_t offset = 0;
            while (offset < wire.size()) {
                auto [error, count] = co_await socket_.write_some(
                    capy::const_buffer(wire.data() + offset, wire.size() - offset));
                if (error || !count || count > wire.size() - offset) {
                    co_return fail(error);
                }
                offset += count;
            }
            co_return std::error_code{};
        }

        // Reads exactly out.size() bytes. If allow_clean_eof_at_start is true and EOF
        // occurs before any byte is read, returns {error, true} without marking failed_.
        struct ReadExactResult {
            std::error_code error;
            bool clean_eof = false;
        };

        auto read_exact(std::span<std::uint8_t> out, bool allow_clean_eof_at_start)
            -> capy::task<ReadExactResult> {
            std::size_t offset = 0;
            while (offset < out.size()) {
                auto [error, count] = co_await socket_.read_some(
                    capy::mutable_buffer(out.data() + offset, out.size() - offset));
                if (count > out.size() - offset) co_return ReadExactResult{fail(), false};
                if ((capy::is_eof(error) || (!error && count == 0)) && offset == 0 && allow_clean_eof_at_start) {
                    co_return ReadExactResult{error, true};
                }
                if (error || count == 0) {
                    co_return ReadExactResult{fail(error), false};
                }
                offset += count;
            }
            co_return ReadExactResult{{}, false};
        }

        auto skip_exact(std::size_t total, bool allow_clean_eof_at_start) -> capy::task<ReadExactResult> {
            std::array<std::uint8_t, 256> scratch{};
            bool at_start = allow_clean_eof_at_start;
            while (total > 0) {
                auto const chunk = std::min(total, scratch.size());
                auto res = co_await read_exact(std::span(scratch).first(chunk), at_start);
                if (res.clean_eof || res.error) co_return res;
                at_start = false;
                total -= chunk;
            }
            co_return ReadExactResult{{}, false};
        }

        auto read_client_hello_header() -> capy::task<std::pair<ReadExactResult, std::uint16_t>> {
            std::array<std::uint8_t, tls_obfs_client_hello_payload_offset> hdr{};
            auto res = co_await read_exact(hdr, false);
            if (res.error) co_return {res, 0};
            auto const rec_len = read_be16(hdr, 3);
            auto const hs_len = read_be24(hdr, 6);
            auto const ext_len = read_be16(hdr, 136);
            auto const payload_len = read_be16(hdr, 140);
            bool const ok = hdr[0] == 0x16 && hdr[1] == 0x03 && (hdr[2] == 0x01 || hdr[2] == 0x03) &&
                            rec_len >= 0xd4u && rec_len <= tls_obfs_record_payload_len &&
                            hdr[5] == 0x01 && static_cast<std::uint32_t>(rec_len) == hs_len + 4u &&
                            hdr[9] == 0x03 && hdr[10] == 0x03 && hdr[43] == 0x20 &&
                            read_be16(hdr, 76) == 0x0038u && hdr[134] == 0x01 && hdr[135] == 0x00 &&
                            hs_len == 0x81u + static_cast<std::uint32_t>(ext_len) &&
                            read_be16(hdr, 138) == 0x0023u &&
                            payload_len > 0 && payload_len <= tls_obfs_record_payload_len &&
                            ext_len >= static_cast<std::size_t>(0x4fu) + payload_len;
            if (!ok) co_return {ReadExactResult{fail(), false}, 0};
            expected_host_len_ = static_cast<std::uint16_t>(ext_len - 0x4fu - payload_len);
            co_return {ReadExactResult{{}, false}, payload_len};
        }

        auto read_client_hello_sni_header() -> capy::task<std::pair<ReadExactResult, std::uint16_t>> {
            std::array<std::uint8_t, tls_obfs_client_hello_name_header_len> hdr{};
            auto res = co_await read_exact(hdr, false);
            if (res.error) co_return {res, 0};
            auto const ext_len = read_be16(hdr, 2);
            auto const list_len = read_be16(hdr, 4);
            auto const host_len = read_be16(hdr, 7);
            bool const ok = hdr[0] == 0x00 && hdr[1] == 0x00 && hdr[6] == 0x00 &&
                            host_len == expected_host_len_ &&
                            static_cast<std::size_t>(ext_len) == static_cast<std::size_t>(host_len) + 5u &&
                            static_cast<std::size_t>(list_len) == static_cast<std::size_t>(host_len) + 3u;
            if (!ok) co_return {ReadExactResult{fail(), false}, 0};
            co_return {ReadExactResult{{}, false}, host_len};
        }

        auto read_and_validate_client_hello() -> capy::task<ReadExactResult> {
            auto [hdr_res, payload_len] = co_await read_client_hello_header();
            if (hdr_res.error) co_return hdr_res;
            Bytes payload(payload_len);
            auto pay_res = co_await read_exact(payload, false);
            if (pay_res.error) co_return pay_res;
            auto [sni_res, host_len] = co_await read_client_hello_sni_header();
            if (sni_res.error) co_return sni_res;
            if (host_len > 0) {
                std::array<std::uint8_t, 256> host_buf{};
                std::size_t left = host_len;
                while (left > 0) {
                    auto const chunk = std::min(left, host_buf.size());
                    auto hres = co_await read_exact(std::span(host_buf).first(chunk), false);
                    if (hres.error) co_return hres;
                    for (std::size_t i = 0; i < chunk; ++i) {
                        if (host_buf[i] <= 0x20u || host_buf[i] >= 0x7fu)
                            co_return ReadExactResult{fail(), false};
                    }
                    left -= chunk;
                }
            }
            std::array<std::uint8_t, tls_obfs_client_hello_trailer_len> trailer{};
            auto tres = co_await read_exact(trailer, false);
            if (tres.error) co_return tres;
            if (!validate_tls_obfs_client_hello_trailer(trailer))
                co_return ReadExactResult{fail(), false};
            hello_payload_ = std::move(payload);
            hello_payload_offset_ = 0;
            hello_received_ = true;
            co_return ReadExactResult{{}, false};
        }

        auto read_server_hello_header() -> capy::task<std::pair<ReadExactResult, std::uint16_t>> {
            std::array<std::uint8_t, tls_obfs_server_hello_payload_offset> hdr{};
            auto res = co_await read_exact(hdr, false);
            if (res.error) co_return {res, 0};
            auto const payload_len = read_be16(hdr, 105);
            bool const ok = hdr[0] == 0x16 && hdr[1] == 0x03 && (hdr[2] == 0x01 || hdr[2] == 0x03) &&
                            read_be16(hdr, 3) == 91u && hdr[5] == 0x02 && read_be24(hdr, 6) == 87u &&
                            hdr[9] == 0x03 && hdr[10] == 0x03 && hdr[43] == 0x20 &&
                            hdr[96] == 0x14 && hdr[97] == 0x03 && hdr[98] == 0x03 &&
                            hdr[99] == 0x00 && hdr[100] == 0x01 && hdr[101] == 0x01 &&
                            hdr[102] == 0x16 && hdr[103] == 0x03 && hdr[104] == 0x03 &&
                            payload_len > 0 && payload_len <= tls_obfs_record_payload_len;
            if (!ok) co_return {ReadExactResult{fail(), false}, 0};
            co_return {ReadExactResult{{}, false}, payload_len};
        }

        auto read_app_record_header() -> capy::task<std::pair<ReadExactResult, std::uint16_t>> {
            std::array<std::uint8_t, tls_obfs_record_header_len> hdr{};
            auto res = co_await read_exact(hdr, true);
            if (res.clean_eof || res.error) co_return {res, 0};
            auto const payload_len = read_be16(hdr, 3);
            if (hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 ||
                payload_len == 0 || payload_len > tls_obfs_record_payload_len) {
                co_return {ReadExactResult{fail(), false}, 0};
            }
            co_return {ReadExactResult{{}, false}, payload_len};
        }

    public:
        TlsObfs(Socket& socket, bool enabled, bool server, std::string_view host = {})
            : socket_(socket),
              host_(host.empty() ? default_tls_obfs_host : host),
              enabled_(enabled),
              server_(server) {}

        TlsObfs(TlsObfs const&) = delete;
        auto operator=(TlsObfs const&) -> TlsObfs& = delete;

        auto cancel() noexcept -> void {
            failed_ = true;
            hello_payload_.clear();
            hello_payload_offset_ = 0;
            socket_.cancel();
        }

        auto read_some(capy::mutable_buffer out) -> capy::task<capy::results<std::size_t>> {
            if (failed_) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
            if (out.size() == 0) co_return capy::results<std::size_t>{std::error_code{}, 0};
            struct Guard {
                TlsObfs& owner;
                bool done = false;
                ~Guard() { if (!done) owner.cancel(); }
            } guard{*this};

            if (!enabled_) {
                auto [error, count] = co_await socket_.read_some(out);
                if (error && !capy::is_eof(error)) co_return capy::results<std::size_t>{fail(error), 0};
                if (count > out.size()) co_return capy::results<std::size_t>{fail(), 0};
                guard.done = true;
                co_return capy::results<std::size_t>{error, count};
            }

            if (server_ && !hello_received_) {
                auto res = co_await read_and_validate_client_hello();
                if (res.error) co_return capy::results<std::size_t>{res.error, 0};
            }
            if (hello_payload_offset_ < hello_payload_.size()) {
                auto const avail = hello_payload_.size() - hello_payload_offset_;
                auto const n = std::min(out.size(), avail);
                std::memcpy(out.data(), hello_payload_.data() + hello_payload_offset_, n);
                hello_payload_offset_ += n;
                if (hello_payload_offset_ == hello_payload_.size()) {
                    hello_payload_.clear();
                    hello_payload_.shrink_to_fit();
                    hello_payload_offset_ = 0;
                }
                guard.done = true;
                co_return capy::results<std::size_t>{std::error_code{}, n};
            }

            while (read_remaining_ == 0) {
                ReadExactResult len_res{};
                std::uint16_t payload_len = 0;
                if (!hello_received_) {
                    hello_received_ = true;
                    auto r = co_await read_server_hello_header();
                    len_res = r.first; payload_len = r.second;
                } else {
                    auto r = co_await read_app_record_header();
                    len_res = r.first; payload_len = r.second;
                }
                if (len_res.clean_eof) {
                    guard.done = true;
                    co_return capy::results<std::size_t>{len_res.error, 0};
                }
                if (len_res.error) co_return capy::results<std::size_t>{len_res.error, 0};
                read_remaining_ = payload_len;
            }

            auto const want = std::min(out.size(), read_remaining_);
            auto [error, count] = co_await socket_.read_some(capy::mutable_buffer(out.data(), want));
            if (count > want) co_return capy::results<std::size_t>{fail(), 0};
            if (error || count == 0) co_return capy::results<std::size_t>{fail(error), 0};
            read_remaining_ -= count;
            guard.done = true;
            co_return capy::results<std::size_t>{std::error_code{}, count};
        }

        auto write_some(capy::const_buffer input) -> capy::task<capy::results<std::size_t>> {
            if (failed_) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
            if (input.size() == 0) co_return capy::results<std::size_t>{std::error_code{}, 0};
            struct Guard {
                TlsObfs& owner;
                bool done = false;
                ~Guard() { if (!done) owner.cancel(); }
            } guard{*this};

            if (!enabled_) {
                auto [error, count] = co_await socket_.write_some(input);
                if (error || !count || count > input.size()) co_return capy::results<std::size_t>{fail(error), 0};
                guard.done = true;
                co_return capy::results<std::size_t>{std::error_code{}, count};
            }

            View const bytes(static_cast<std::uint8_t const*>(input.data()), input.size());
            Bytes wire;
            if (!hello_sent_) {
                auto built = server_ ? build_tls_obfs_server_hello(bytes)
                                     : build_tls_obfs_client_hello(host_, bytes);
                if (!built) co_return capy::results<std::size_t>{fail(std::make_error_code(std::errc::io_error)), 0};
                wire = std::move(*built);
                hello_sent_ = true;
            } else {
                auto const records = (bytes.size() + tls_obfs_record_payload_len - 1) / tls_obfs_record_payload_len;
                wire.reserve(bytes.size() + records * tls_obfs_record_header_len);
                append_tls_obfs_records(wire, bytes);
            }

            if (auto err = co_await write_all(wire); err) {
                co_return capy::results<std::size_t>{err, 0};
            }
            guard.done = true;
            co_return capy::results<std::size_t>{std::error_code{}, input.size()};
        }
    };
}
