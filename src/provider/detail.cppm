module provider:detail;
import std;
import encoding.base64;
import encoding.hex;
import encoding.json;
import platform.ip_address;
import rules.regex;
import provider.types;

namespace provider::detail {
    inline auto trim(std::string_view s) noexcept -> std::string_view {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
        return s;
    }

    inline auto lower_ascii(std::string_view s) -> std::string {
        std::string out(s);
        for (auto& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        return out;
    }

    inline auto hex_val(char c) noexcept -> int {
        return encoding::hex_value(c);
    }

    inline auto hex_encode(std::span<std::uint8_t const> bytes) -> std::string {
        return encoding::hex_encode(bytes);
    }

    inline auto percent_decode(std::string_view in) -> std::string {
        std::string out;
        out.reserve(in.size());
        for (std::size_t i = 0; i < in.size(); ++i) {
            if (in[i] == '%' && i + 2 < in.size()) {
                int hi = hex_val(in[i + 1]), lo = hex_val(in[i + 2]);
                if (hi >= 0 && lo >= 0) {
                    out.push_back(static_cast<char>((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            out.push_back(in[i]);
        }
        return out;
    }

    inline auto base64_decode(std::string_view in) -> std::optional<std::string> {
        return encoding::decode_base64_flexible(in);
    }

    inline auto split_host_port(std::string_view hp) -> std::expected<std::pair<std::string, std::uint16_t>, std::string> {
        auto parsed = platform::split_host_port(hp);
        if (!parsed) return std::unexpected("invalid host:port");
        return std::pair{std::string(parsed->host), parsed->port};
    }

    inline auto sanitize_tag(std::string_view raw, std::string_view fallback) -> std::string {
        std::string out;
        for (unsigned char c : raw) {
            if (std::isalnum(c) || c == '-' || c == '_') out.push_back(static_cast<char>(c));
            else if (c == ' ' || c == '.' || c == '+' || c == '/') out.push_back('-');
        }
        while (!out.empty() && out.front() == '-') out.erase(out.begin());
        while (!out.empty() && out.back() == '-') out.pop_back();
        if (out.empty()) out = std::string(fallback);
        if (out.size() > 64) out.resize(64);
        if (out == "direct" || out == "block") out += "-node";
        return out;
    }

    inline auto kdl_escape(std::string_view s) -> std::string {
        std::string out;
        out.reserve(s.size() + 2);
        out.push_back('"');
        for (char c : s) {
            if (c == '\\' || c == '"') out.push_back('\\');
            if (c != '\r' && c != '\n' && c != '\0') out.push_back(c);
        }
        out.push_back('"');
        return out;
    }

    inline auto normalize_reality_pbk(std::string_view pbk) -> std::optional<std::string> {
        if (pbk.size() == 64 && std::ranges::all_of(pbk, [](char c) { return hex_val(c) >= 0; }))
            return lower_ascii(pbk);
        if (auto raw = base64_decode(pbk); raw && raw->size() == 32)
            return hex_encode({reinterpret_cast<std::uint8_t const*>(raw->data()), raw->size()});
        return std::nullopt;
    }

    inline auto decode_base64_32(std::string_view s) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (s.size() != 43 && s.size() != 44) return std::nullopt;
        if (s.size() == 44) {
            if (s.back() != '=') return std::nullopt;
            s.remove_suffix(1);
        }
        bool saw_std = false, saw_url = false;
        std::array<std::uint8_t, 32> out{};
        std::uint32_t acc = 0;
        int bits = 0;
        std::size_t idx = 0;
        for (char ch : s) {
            int val = -1;
            if (ch >= 'A' && ch <= 'Z') val = ch - 'A';
            else if (ch >= 'a' && ch <= 'z') val = ch - 'a' + 26;
            else if (ch >= '0' && ch <= '9') val = ch - '0' + 52;
            else if (ch == '+') { val = 62; saw_std = true; }
            else if (ch == '/') { val = 63; saw_std = true; }
            else if (ch == '-') { val = 62; saw_url = true; }
            else if (ch == '_') { val = 63; saw_url = true; }
            else return std::nullopt;
            if (saw_std && saw_url) return std::nullopt;
            acc = (acc << 6) | static_cast<std::uint32_t>(val);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (idx >= out.size()) return std::nullopt;
                out[idx++] = static_cast<std::uint8_t>((acc >> bits) & 0xffu);
            }
        }
        if (idx != out.size() || bits != 2 || (acc & 0x03u) != 0) return std::nullopt;
        return out;
    }

    inline auto normalize_sha256_pin(std::string_view pin) -> std::optional<std::string> {
        auto s = trim(pin);
        auto eq_ci = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i)
                if (std::tolower(static_cast<unsigned char>(a[i])) != b[i]) return false;
            return true;
        };
        if (s.size() >= 7 && (eq_ci(s.substr(0, 7), "sha256:") || eq_ci(s.substr(0, 7), "sha256/")))
            s.remove_prefix(7);
        else if (s.size() >= 8 && eq_ci(s.substr(0, 8), "sha-256:"))
            s.remove_prefix(8);
        if (s.size() == 64 && std::ranges::all_of(s, [](char c) { return hex_val(c) >= 0; }))
            return lower_ascii(s);
        if (s.size() == 95) {
            std::string hex;
            hex.reserve(64);
            for (std::size_t i = 0; i < 32; ++i) {
                if (hex_val(s[i * 3]) < 0 || hex_val(s[i * 3 + 1]) < 0) return std::nullopt;
                if (i < 31 && s[i * 3 + 2] != ':') return std::nullopt;
                hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i * 3]))));
                hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i * 3 + 1]))));
            }
            return hex;
        }
        if (auto raw = decode_base64_32(s))
            return hex_encode(*raw);
        return std::nullopt;
    }

    inline auto normalize_sha256_pins(std::vector<std::string> const& raw, std::string_view tag,
                                      std::string_view kind) -> std::expected<std::vector<std::string>, std::string> {
        std::vector<std::string> out;
        out.reserve(std::min<std::size_t>(raw.size(), 16));
        for (auto const& item : raw) {
            auto norm = normalize_sha256_pin(item);
            if (!norm) return std::unexpected("invalid " + std::string(kind) + " pin on " + std::string(tag));
            if (!std::ranges::contains(out, *norm)) {
                if (out.size() >= 16)
                    return std::unexpected(std::string(kind) + " exceeds 16 pins on " + std::string(tag));
                out.push_back(std::move(*norm));
            }
        }
        return out;
    }

    struct YamlVal {
        enum class Kind { null_v, bool_v, int_v, str_v, arr_v, map_v } kind = Kind::null_v;
        bool bval = false;
        std::int64_t ival = 0;
        std::string sval;
        std::vector<YamlVal> arr;
        std::vector<std::pair<std::string, YamlVal>> map;

        [[nodiscard]] auto get(std::string_view key) const noexcept -> YamlVal const*;
        auto set(std::string key, YamlVal val) -> void;
        [[nodiscard]] auto as_str() const -> std::string;
        [[nodiscard]] auto as_int() const -> std::optional<std::int64_t>;
        [[nodiscard]] auto as_bool(bool def = false) const noexcept -> bool;
    };

    inline auto protocol_kdl_name(ProxyProtocol p) noexcept -> std::string_view {
        switch (p) {
        case ProxyProtocol::vless: return "vless";
        case ProxyProtocol::trojan: return "trojan";
        case ProxyProtocol::shadowsocks: return "shadowsocks";
        case ProxyProtocol::hysteria2: return "hysteria2";
        case ProxyProtocol::tuic: return "tuic";
        case ProxyProtocol::anytls: return "anytls";
        case ProxyProtocol::snell: return "snell";
        case ProxyProtocol::naive: return "naive";
        case ProxyProtocol::ssh: return "ssh";
        case ProxyProtocol::socks5: return "socks5";
        case ProxyProtocol::http_connect: return "http-connect";
        case ProxyProtocol::wireguard: return "wireguard";
        }
        return "vless";
    }

    inline auto json_escape(std::string_view s) -> std::string {
        return encoding::json_quote(s);
    }

    struct StagedSecret {
        std::string unique;
        std::string path;
        std::string content;
    };

    [[nodiscard]] auto stage_provider_secret(ConvertOptions const& opts,
        std::set<std::string> const& committed_secrets, std::set<std::string>& pending_secrets,
        std::vector<StagedSecret>& staged, std::string_view hint, std::string_view content)
        -> std::expected<std::string, std::string>;

    [[nodiscard]] auto commit_provider_secrets(ConvertOptions const& opts,
        std::set<std::string>& committed_secrets, std::vector<StagedSecret> const& staged,
        std::vector<std::string>* written_paths = nullptr)
        -> std::expected<void, std::string>;

    [[nodiscard]] auto parse_yaml_dom(std::string_view body) -> std::expected<YamlVal, std::string>;
    [[nodiscard]] auto parse_uri_list(std::string_view body, bool was_base64)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto parse_clash_yaml(std::string_view body)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto parse_singbox_or_sip008(std::string_view body, ProviderFormat hint)
        -> std::expected<ParsedDocument, std::string>;
}
