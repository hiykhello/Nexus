export module tailscale.control_key_fetch;
import std;
import http.connect;
import http.header;
import tailscale.control;
import tls.byte_stream;
import tls.connector;
import capy;

export namespace tailscale::control_key_fetch {
    using Clock = std::chrono::steady_clock;

    inline constexpr std::string_view default_control_url = "https://controlplane.tailscale.com";
    inline constexpr std::uint16_t default_capability_version = 148;
    inline constexpr std::size_t max_key_response_bytes = 64 << 10;
    inline constexpr std::size_t max_url_bytes = 2048;

    enum class Error : std::uint8_t {
        invalid_url,
        insecure_scheme,
        invalid_version,
        connect,
        timeout,
        transport,
        http_header,
        http_status,
        http_body,
        size,
        truncated,
        json,
        schema,
        duplicate,
        invalid_key,
        zero_key,
    };

    struct Failure {
        Error error;
        unsigned status = 0;
        auto operator==(Failure const&) const -> bool = default;
    };

    struct ParsedControlUrl {
        bool use_tls = true;
        bool is_ip = false;
        std::string scheme;
        std::string host;
        std::uint16_t port = 443;
        std::string authority;
        std::string base_path;

        [[nodiscard]] auto key_path(std::uint16_t capability_version = default_capability_version) const -> std::string;
        [[nodiscard]] auto ts2021_path() const -> std::string;
        auto operator==(ParsedControlUrl const&) const -> bool = default;
    };

    struct ControlPublicKeys {
        control::ControlPublic public_key;
        std::optional<control::ControlPublic> legacy_public_key;
        auto operator==(ControlPublicKeys const&) const -> bool = default;
    };

    // Returns default_control_url when url is empty, otherwise url unchanged.
    [[nodiscard]] auto normalize_control_url(std::string_view url) noexcept -> std::string_view;

    // Parses a Tailscale or Headscale control URL (empty -> default_control_url).
    // Supports custom ports, IPv4/IPv6 literals, and optional base path prefixes.
    // Plain http:// is rejected unless allow_insecure_http is explicitly true.
    [[nodiscard]] auto parse_control_url(std::string_view url = {}, bool allow_insecure_http = false) noexcept
        -> std::expected<ParsedControlUrl, Failure>;

    // Strictly parses a non-zero Tailscale machine public key ("mkey:<64-hex>").
    [[nodiscard]] auto parse_machine_public_key(std::string_view text) noexcept
        -> std::expected<control::ControlPublic, Failure>;

    // Formats a ControlPublic key as lowercase "mkey:<64-hex>".
    [[nodiscard]] auto format_machine_public_key(control::ControlPublic const& key) -> std::string;

    // Encodes an HTTP/1.1 GET /key?v=<capver> request targeting a parsed control URL.
    [[nodiscard]] auto encode_key_request(ParsedControlUrl const& target,
                                          std::uint16_t capability_version = default_capability_version) noexcept
        -> std::expected<std::string, Failure>;

    // Parses OverTLSPublicKeyResponse JSON body from GET /key?v=<capver>.
    // Enforces strict key format, rejects zero publicKey, duplicate keys, and oversized payloads.
    [[nodiscard]] auto parse_key_response_json(std::span<std::uint8_t const> body) noexcept
        -> std::expected<ControlPublicKeys, Failure>;
    [[nodiscard]] auto parse_key_response_json(std::string_view body) noexcept
        -> std::expected<ControlPublicKeys, Failure>;

    // Validates HTTP status code (must be 200) and parses the JSON body.
    [[nodiscard]] auto parse_key_response(unsigned status, std::span<std::uint8_t const> body) noexcept
        -> std::expected<ControlPublicKeys, Failure>;

    // Incremental HTTP/1.1 response decoder bounded to max_header_bytes + max_key_response_bytes.
    class KeyHttpResponseDecoder {
        enum class Stage : std::uint8_t { header, fixed, chunked, close_delimited, complete, failed };
        Stage stage_ = Stage::header;
        unsigned status_ = 0;
        std::uint64_t expected_length_ = 0;
        std::string header_buf_;
        std::string body_buf_;
        http::ChunkDecoder chunk_decoder_{http::ChunkOutput::payload};
        std::optional<Failure> failure_;

        auto fail(Failure f) noexcept -> void;
        auto parse_headers() noexcept -> bool;
        auto consume_body(std::string_view data) noexcept -> bool;
    public:
        KeyHttpResponseDecoder() = default;
        KeyHttpResponseDecoder(KeyHttpResponseDecoder const&) = delete;
        auto operator=(KeyHttpResponseDecoder const&) -> KeyHttpResponseDecoder& = delete;

        auto feed(std::span<std::uint8_t const> bytes) noexcept -> std::expected<bool, Failure>;
        auto finish() noexcept -> std::expected<ControlPublicKeys, Failure>;
        [[nodiscard]] auto complete() const noexcept -> bool { return stage_ == Stage::complete; }
        [[nodiscard]] auto status() const noexcept -> unsigned { return status_; }
    };

    // Parses a complete HTTP/1.1 wire response into ControlPublicKeys.
    [[nodiscard]] auto parse_http_key_response(std::span<std::uint8_t const> wire) noexcept
        -> std::expected<ControlPublicKeys, Failure>;

    // Executes GET /key?v=<capver> over an already-connected TLS/byte stream.
    template<class Stream>
    auto fetch_control_key_on_stream(Stream& stream, ParsedControlUrl const& target,
                                     Clock::time_point deadline,
                                     std::uint16_t capability_version = default_capability_version)
        -> capy::task<std::expected<ControlPublicKeys, Failure>> {
        if (Clock::now() >= deadline) co_return std::unexpected(Failure{Error::timeout});
        auto request = encode_key_request(target, capability_version);
        if (!request) co_return std::unexpected(request.error());
        auto req_bytes = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(request->data()), request->size());
        if (!co_await stream.send(req_bytes, deadline)) {
            co_return std::unexpected(Failure{Clock::now() >= deadline ? Error::timeout : Error::transport});
        }
        KeyHttpResponseDecoder decoder;
        std::array<std::uint8_t, 4096> chunk{};
        while (!decoder.complete()) {
            auto count = co_await stream.read(chunk, deadline);
            if (!count) {
                co_return std::unexpected(Failure{Clock::now() >= deadline ? Error::timeout : Error::transport});
            }
            if (*count == 0) break;
            auto ready = decoder.feed(std::span(chunk).first(*count));
            if (!ready) co_return std::unexpected(ready.error());
        }
        co_return decoder.finish();
    }

    // Connects via a Nexus TLS connector (e.g., tls::detail::PhysicalConnector) and fetches
    // the control plane's Curve25519 public key via GET /key?v=<capability_version>.
    template<class Connector>
    auto fetch_control_key(Connector& connector, ParsedControlUrl const& target,
                           Clock::time_point deadline,
                           std::uint16_t capability_version = default_capability_version)
        -> capy::task<std::expected<ControlPublicKeys, Failure>> {
        if (Clock::now() >= deadline) co_return std::unexpected(Failure{Error::timeout});
        auto connected = co_await connector.start(deadline);
        if (connected != tls::detail::ConnectResult::connected || !connector.application()) {
            connector.cancel();
            co_return std::unexpected(Failure{
                connected == tls::detail::ConnectResult::timeout ? Error::timeout : Error::connect});
        }
        tls::detail::ByteStream<typename Connector::Socket> stream(*connector.application());
        auto result = co_await fetch_control_key_on_stream(stream, target, deadline, capability_version);
        stream.cancel();
        connector.cancel();
        co_return result;
    }
}
