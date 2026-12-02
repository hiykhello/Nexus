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
        bool session_name_skipped_ = false;
        bool failed_ = false;
        std::size_t read_remaining_ = 0;

        auto fail(std::error_code error = {}) noexcept -> std::error_code {
            failed_ = true;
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

        auto read_record_length(std::size_t header_len, bool allow_clean_eof_at_start)
            -> capy::task<std::pair<ReadExactResult, std::uint16_t>> {
            auto skipped = co_await skip_exact(header_len - 2, allow_clean_eof_at_start);
            if (skipped.clean_eof || skipped.error) co_return {skipped, 0};
            std::array<std::uint8_t, 2> len_bytes{};
            auto read_len = co_await read_exact(len_bytes, false);
            if (read_len.error) co_return {read_len, 0};
            auto const payload_len = static_cast<std::uint16_t>(
                (static_cast<unsigned>(len_bytes[0]) << 8) | len_bytes[1]);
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

            while (read_remaining_ == 0) {
                std::size_t header_len = tls_obfs_record_header_len;
                bool allow_clean_eof = true;
                if (!hello_received_) {
                    hello_received_ = true;
                    allow_clean_eof = false;
                    header_len = server_ ? tls_obfs_client_hello_payload_offset
                                         : tls_obfs_server_hello_payload_offset;
                } else if (server_ && !session_name_skipped_) {
                    session_name_skipped_ = true;
                    auto [sni_res, host_len] = co_await read_record_length(
                        tls_obfs_client_hello_name_header_len, false);
                    if (sni_res.error) co_return capy::results<std::size_t>{sni_res.error, 0};
                    auto tail = co_await skip_exact(
                        static_cast<std::size_t>(host_len) + tls_obfs_client_hello_trailer_len, false);
                    if (tail.error) co_return capy::results<std::size_t>{tail.error, 0};
                }
                auto [len_res, payload_len] = co_await read_record_length(header_len, allow_clean_eof);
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
