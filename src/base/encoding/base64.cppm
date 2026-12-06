export module encoding.base64;
import std;

export namespace encoding {
    [[nodiscard]] auto decode_base64_exact(std::span<char const> input, std::span<std::uint8_t> output) noexcept -> bool;
    [[nodiscard]] auto encode_base64(std::span<std::uint8_t const> input, bool url_safe = false, bool pad = true) -> std::string;
    [[nodiscard]] auto encode_base64url(std::span<std::uint8_t const> input, bool pad = false) -> std::string;
    // Strict RFC 4648 standard Base64 decode into a caller-provided span (zero heap allocation).
    [[nodiscard]] auto decode_base64_strict(std::string_view in, std::span<std::uint8_t> out) noexcept
        -> std::optional<std::size_t>;
    // Strict RFC 4648 standard Base64 decode (non-empty, multiple of 4, canonical padding bits).
    [[nodiscard]] auto decode_base64_strict(std::string_view in, std::vector<std::uint8_t>& out) -> bool;
    // PEM / OpenSSH Base64 decode: ignores ASCII whitespace, rejects characters after '=', enforces zero tail bits.
    [[nodiscard]] auto decode_base64_pem(std::string_view text) -> std::optional<std::vector<std::uint8_t>>;
    // Flexible subscription/URI Base64 decode: accepts standard and URL-safe alphabets, ignores whitespace and '='.
    [[nodiscard]] auto decode_base64_flexible(std::string_view in) -> std::optional<std::string>;
}
