// RFC 4226 HOTP / RFC 6238 TOTP generator and XML auth form helpers for OpenConnect.
export module relay.endpoints.openconnect_otp;
import std;
import config.endpoint_types;
import crypto;
import encoding.hex;
import openconnect.types;
import openconnect.auth;

export namespace relay::endpoints {
    enum class OtpHash : std::uint8_t { sha1, sha256, sha512 };

    struct OtpConfig {
        config::OpenConnectTokenMode mode = config::OpenConnectTokenMode::none;
        OtpHash hash = OtpHash::sha1;
        std::vector<std::uint8_t> secret;
        std::uint8_t digits = 6;
        std::uint32_t period_s = 30;
        std::uint64_t counter = 0;

        OtpConfig() = default;
        ~OtpConfig() { crypto::cleanse(secret); }
        OtpConfig(OtpConfig const& other) = default;
        auto operator=(OtpConfig const& other) -> OtpConfig& {
            if (this != &other) {
                crypto::cleanse(secret);
                mode = other.mode;
                hash = other.hash;
                secret = other.secret;
                digits = other.digits;
                period_s = other.period_s;
                counter = other.counter;
            }
            return *this;
        }
        OtpConfig(OtpConfig&& other) noexcept
            : mode(other.mode), hash(other.hash), secret(std::move(other.secret)),
              digits(other.digits), period_s(other.period_s), counter(other.counter) {
            other.mode = config::OpenConnectTokenMode::none;
        }
        auto operator=(OtpConfig&& other) noexcept -> OtpConfig& {
            if (this != &other) {
                crypto::cleanse(secret);
                mode = other.mode;
                hash = other.hash;
                secret = std::move(other.secret);
                digits = other.digits;
                period_s = other.period_s;
                counter = other.counter;
                other.mode = config::OpenConnectTokenMode::none;
            }
            return *this;
        }
        [[nodiscard]] auto active() const noexcept -> bool {
            return mode != config::OpenConnectTokenMode::none && !secret.empty();
        }
    };

    struct AuthFormHints {
        bool has_password = false;
        bool has_secondary_password = false;
        bool has_answer = false;
        bool looks_like_otp_prompt = false;
    };

    namespace otp_detail {
        struct StrWipe {
            std::string& s;
            ~StrWipe() {
                if (!s.empty())
                    crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
            }
        };

        [[nodiscard]] inline auto trim_ws(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n'))
                sv.remove_prefix(1);
            while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n'))
                sv.remove_suffix(1);
            return sv;
        }

        [[nodiscard]] inline auto eq_icase(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        }

        [[nodiscard]] inline auto contains_icase(std::string_view hay, std::string_view needle) noexcept -> bool {
            if (needle.empty() || hay.size() < needle.size()) return false;
            for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
                if (eq_icase(hay.substr(i, needle.size()), needle)) return true;
            }
            return false;
        }

        [[nodiscard]] inline auto parse_hash_name(std::string_view v) noexcept -> std::optional<OtpHash> {
            if (eq_icase(v, "sha1") || eq_icase(v, "sha-1")) return OtpHash::sha1;
            if (eq_icase(v, "sha256") || eq_icase(v, "sha-256")) return OtpHash::sha256;
            if (eq_icase(v, "sha512") || eq_icase(v, "sha-512")) return OtpHash::sha512;
            return std::nullopt;
        }

        [[nodiscard]] inline auto url_decode(std::string_view in) -> std::string {
            std::string out;
            out.reserve(in.size());
            for (std::size_t i = 0; i < in.size(); ++i) {
                if (in[i] == '%' && i + 2 < in.size()) {
                    unsigned byte = 0;
                    auto [end, ec] = std::from_chars(in.data() + i + 1, in.data() + i + 3, byte, 16);
                    if (ec == std::errc{} && end == in.data() + i + 3) {
                        out.push_back(static_cast<char>(byte));
                        i += 2;
                        continue;
                    }
                }
                out.push_back(in[i]);
            }
            return out;
        }

        [[nodiscard]] inline auto escape_xml(std::string_view text) -> std::string {
            std::string out;
            out.reserve(text.size());
            for (char c : text) {
                switch (c) {
                case '&': out += "&amp;"; break;
                case '<': out += "&lt;"; break;
                case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break;
                case '\'': out += "&apos;"; break;
                default: out.push_back(c); break;
                }
            }
            return out;
        }

        [[nodiscard]] inline auto has_ctl_or_nul(std::string_view sv, bool allow_sp_tab) noexcept -> bool {
            for (unsigned char c : sv) {
                if (c == '\r' || c == '\n' || c == '\0' || c == 0x7f) return true;
                if (c < 0x20 && !(allow_sp_tab && c == '\t')) return true;
                if (!allow_sp_tab && c == ' ') return true;
            }
            return false;
        }
    }

    // RFC 4648 Section 6 Base32 decoder (case-insensitive, ignores spaces/hyphens, optional '=' padding).
    [[nodiscard]] inline auto decode_base32_secret(std::string_view text)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out;
        out.reserve((text.size() * 5u) / 8u + 1u);
        std::uint32_t buffer = 0;
        int bits = 0;
        bool seen_pad = false;
        for (char ch : text) {
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') continue;
            if (ch == '=') { seen_pad = true; continue; }
            if (seen_pad) { crypto::cleanse(out); return std::unexpected("invalid base32 OTP secret padding"); }
            std::uint32_t val = 0;
            if (ch >= 'A' && ch <= 'Z') val = static_cast<std::uint32_t>(ch - 'A');
            else if (ch >= 'a' && ch <= 'z') val = static_cast<std::uint32_t>(ch - 'a');
            else if (ch >= '2' && ch <= '7') val = static_cast<std::uint32_t>(ch - '2' + 26);
            else { crypto::cleanse(out); return std::unexpected("invalid base32 OTP secret character"); }
            buffer = (buffer << 5) | val;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xffu));
            }
        }
        if (out.empty()) return std::unexpected("empty OTP secret");
        return out;
    }

    [[nodiscard]] inline auto decode_otp_secret_value(std::string_view raw)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        auto v = otp_detail::trim_ws(raw);
        if (v.empty()) return std::unexpected("empty OTP secret");
        if (v.size() > 4 && otp_detail::eq_icase(v.substr(0, 4), "hex:")) {
            auto hex = otp_detail::trim_ws(v.substr(4));
            if (hex.empty() || (hex.size() % 2) != 0) return std::unexpected("invalid hex OTP secret length");
            std::vector<std::uint8_t> out(hex.size() / 2);
            if (!encoding::hex_decode(hex, out)) {
                crypto::cleanse(out);
                return std::unexpected("invalid hex OTP secret");
            }
            return out;
        }
        return decode_base32_secret(v);
    }

    // RFC 4226 HOTP with BoringSSL HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512.
    [[nodiscard]] inline auto generate_hotp(std::span<std::uint8_t const> secret,
                                            std::uint64_t counter,
                                            std::uint8_t digits = 6,
                                            OtpHash hash = OtpHash::sha1)
        -> std::expected<std::string, std::string> {
        if (secret.empty() || digits < 6 || digits > 8)
            return std::unexpected("invalid HOTP parameters");
        std::array<std::uint8_t, 8> msg{};
        for (int i = 7; i >= 0; --i) {
            msg[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(counter & 0xffu);
            counter >>= 8;
        }
        std::vector<std::uint8_t> mac;
        struct MacWipe { std::vector<std::uint8_t>& v; ~MacWipe() { crypto::cleanse(v); } } wipe{mac};
        if (hash == OtpHash::sha1) {
            auto ctx = crypto::HmacSha1Context::create(secret);
            if (!ctx || !ctx->update(msg)) return std::unexpected("HOTP HMAC-SHA1 failed");
            auto snap = ctx->snapshot();
            if (!snap) return std::unexpected("HOTP HMAC-SHA1 snapshot failed");
            mac.assign(snap->begin(), snap->end());
            crypto::cleanse(*snap);
        } else {
            auto alg = (hash == OtpHash::sha512) ? crypto::Hash::sha512 : crypto::Hash::sha256;
            auto res = crypto::hmac(alg, secret, msg);
            if (!res) return std::unexpected("HOTP HMAC failed");
            mac = std::move(*res);
        }
        if (mac.size() < 20) return std::unexpected("HOTP digest too short");
        std::size_t const off = static_cast<std::size_t>(mac.back() & 0x0fu);
        if (off + 4 > mac.size()) return std::unexpected("HOTP dynamic truncation out of bounds");
        std::uint32_t const bin_code =
            ((static_cast<std::uint32_t>(mac[off]) & 0x7fu) << 24) |
            (static_cast<std::uint32_t>(mac[off + 1]) << 16) |
            (static_cast<std::uint32_t>(mac[off + 2]) << 8) |
            static_cast<std::uint32_t>(mac[off + 3]);
        std::uint32_t mod = 1;
        for (std::uint8_t i = 0; i < digits; ++i) mod *= 10u;
        std::uint32_t const otp = bin_code % mod;
        return std::format("{:0{}}", otp, static_cast<unsigned>(digits));
    }

    // RFC 6238 TOTP with BoringSSL HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512.
    [[nodiscard]] inline auto generate_totp(std::span<std::uint8_t const> secret,
                                            std::int64_t unix_time_s,
                                            std::uint32_t period_s = 30,
                                            std::uint8_t digits = 6,
                                            OtpHash hash = OtpHash::sha1,
                                            std::int64_t t0_s = 0)
        -> std::expected<std::string, std::string> {
        if (period_s == 0 || unix_time_s < t0_s)
            return std::unexpected("invalid TOTP time or period");
        auto const steps = static_cast<std::uint64_t>((unix_time_s - t0_s) / static_cast<std::int64_t>(period_s));
        return generate_hotp(secret, steps, digits, hash);
    }

    // Parse token-secret-file supporting otpauth:// URI, key=value lines, hex:<hex>, or raw Base32.
    [[nodiscard]] inline auto parse_otp_secret_file(std::string_view text,
                                                    config::OpenConnectTokenMode mode)
        -> std::expected<OtpConfig, std::string> {
        if (mode == config::OpenConnectTokenMode::none)
            return std::unexpected("OTP token-mode is disabled");
        auto trimmed = otp_detail::trim_ws(text);
        if (trimmed.empty()) return std::unexpected("OpenConnect token-secret-file is empty");

        OtpConfig cfg;
        cfg.mode = mode;

        auto apply_param = [&](std::string_view k, std::string_view v) -> std::expected<void, std::string> {
            auto key = otp_detail::trim_ws(k);
            auto val = otp_detail::trim_ws(v);
            if (otp_detail::eq_icase(key, "secret")) {
                auto dec = decode_otp_secret_value(val);
                if (!dec) return std::unexpected(dec.error());
                crypto::cleanse(cfg.secret);
                cfg.secret = std::move(*dec);
            } else if (otp_detail::eq_icase(key, "algorithm") || otp_detail::eq_icase(key, "hash")) {
                auto h = otp_detail::parse_hash_name(val);
                if (!h) return std::unexpected("unsupported OTP hash algorithm");
                cfg.hash = *h;
            } else if (otp_detail::eq_icase(key, "digits")) {
                unsigned d = 0;
                auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), d);
                if (ec != std::errc{} || end != val.data() + val.size() || d < 6 || d > 8)
                    return std::unexpected("OTP digits must be 6..8");
                cfg.digits = static_cast<std::uint8_t>(d);
            } else if (otp_detail::eq_icase(key, "period")) {
                std::uint32_t p = 0;
                auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), p);
                if (ec != std::errc{} || end != val.data() + val.size() || p == 0 || p > 3600)
                    return std::unexpected("OTP period must be 1..3600");
                cfg.period_s = p;
            } else if (otp_detail::eq_icase(key, "counter")) {
                std::uint64_t c = 0;
                auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), c);
                if (ec != std::errc{} || end != val.data() + val.size())
                    return std::unexpected("invalid OTP counter");
                cfg.counter = c;
            }
            return {};
        };

        if (trimmed.size() > 10 && otp_detail::eq_icase(trimmed.substr(0, 10), "otpauth://")) {
            auto q = trimmed.find('?');
            if (q == std::string_view::npos || q + 1 >= trimmed.size())
                return std::unexpected("invalid otpauth URI");
            auto type_part = trimmed.substr(10, q - 10);
            auto slash = type_part.find('/');
            auto uri_type = (slash == std::string_view::npos) ? type_part : type_part.substr(0, slash);
            if (mode == config::OpenConnectTokenMode::totp && !otp_detail::eq_icase(uri_type, "totp"))
                return std::unexpected("otpauth URI type does not match token-mode totp");
            if (mode == config::OpenConnectTokenMode::hotp && !otp_detail::eq_icase(uri_type, "hotp"))
                return std::unexpected("otpauth URI type does not match token-mode hotp");
            std::string_view query = trimmed.substr(q + 1);
            std::size_t pos = 0;
            while (pos < query.size()) {
                auto amp = query.find('&', pos);
                auto pair = (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
                pos = (amp == std::string_view::npos) ? query.size() : amp + 1;
                auto eq = pair.find('=');
                if (eq == std::string_view::npos) continue;
                std::string decoded_val = otp_detail::url_decode(pair.substr(eq + 1));
                otp_detail::StrWipe wipe_val{decoded_val};
                if (auto ok = apply_param(pair.substr(0, eq), decoded_val); !ok) return std::unexpected(ok.error());
            }
            if (cfg.secret.empty()) return std::unexpected("otpauth URI missing secret parameter");
            return cfg;
        }

        if (trimmed.find('\n') != std::string_view::npos || trimmed.find('=') != std::string_view::npos) {
            bool has_kv = false;
            std::size_t pos = 0;
            while (pos < trimmed.size()) {
                auto nl = trimmed.find('\n', pos);
                auto line = otp_detail::trim_ws((nl == std::string_view::npos) ? trimmed.substr(pos) : trimmed.substr(pos, nl - pos));
                pos = (nl == std::string_view::npos) ? trimmed.size() : nl + 1;
                if (line.empty() || line.starts_with('#')) continue;
                auto eq = line.find('=');
                if (eq != std::string_view::npos && eq > 0 &&
                    (otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "secret") ||
                     otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "algorithm") ||
                     otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "hash") ||
                     otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "digits") ||
                     otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "period") ||
                     otp_detail::eq_icase(otp_detail::trim_ws(line.substr(0, eq)), "counter"))) {
                    has_kv = true;
                    if (auto ok = apply_param(line.substr(0, eq), line.substr(eq + 1)); !ok)
                        return std::unexpected(ok.error());
                }
            }
            if (has_kv) {
                if (cfg.secret.empty()) return std::unexpected("OTP secret file missing secret=");
                return cfg;
            }
        }

        auto dec = decode_otp_secret_value(trimmed);
        if (!dec) return std::unexpected(dec.error());
        cfg.secret = std::move(*dec);
        return cfg;
    }

    [[nodiscard]] inline auto analyze_auth_form(std::string_view xml) noexcept -> AuthFormHints {
        AuthFormHints h{};
        h.has_secondary_password = otp_detail::contains_icase(xml, "name=\"secondary_password\"") ||
                                   otp_detail::contains_icase(xml, "name='secondary_password'") ||
                                   otp_detail::contains_icase(xml, "<secondary_password");
        h.has_answer = otp_detail::contains_icase(xml, "name=\"answer\"") ||
                       otp_detail::contains_icase(xml, "name='answer'");
        h.has_password = otp_detail::contains_icase(xml, "name=\"password\"") ||
                         otp_detail::contains_icase(xml, "name='password'");
        h.looks_like_otp_prompt = h.has_secondary_password || h.has_answer ||
                                  otp_detail::contains_icase(xml, "totp") ||
                                  otp_detail::contains_icase(xml, "hotp") ||
                                  otp_detail::contains_icase(xml, "otp") ||
                                  otp_detail::contains_icase(xml, "token") ||
                                  otp_detail::contains_icase(xml, "passcode") ||
                                  otp_detail::contains_icase(xml, "verification code");
        return h;
    }

    // Build an OpenConnect XML auth HTTP POST including optional secondary_password or answer OTP field.
    [[nodiscard]] inline auto build_otp_http_auth_request(std::string_view host,
                                                          openconnect::AuthRequest const& req,
                                                          std::string_view otp_code,
                                                          AuthFormHints const& hints) -> std::string {
        if (otp_code.empty() || (!hints.has_secondary_password && !hints.has_answer)) {
            return openconnect::build_http_auth_request(host, req, false);
        }
        if (host.empty() || otp_detail::has_ctl_or_nul(host, false) ||
            otp_detail::has_ctl_or_nul(req.user_agent, true) ||
            otp_detail::has_ctl_or_nul(req.username, true) ||
            otp_detail::has_ctl_or_nul(req.group, true) ||
            req.password.find('\0') != std::string::npos ||
            req.opaque.find('\0') != std::string::npos ||
            otp_detail::has_ctl_or_nul(otp_code, false) ||
            otp_detail::has_ctl_or_nul(req.client_cert_fingerprint_hex, false)) {
            return {};
        }
        std::string esc_pw = otp_detail::escape_xml(req.password);
        std::string esc_otp = otp_detail::escape_xml(otp_code);
        otp_detail::StrWipe pw_wipe{esc_pw}, otp_wipe{esc_otp};
        std::string opaque_block = req.opaque.empty()
            ? std::string{}
            : std::format("  <opaque>{}</opaque>\n", req.opaque);
        std::string auth_fields;
        otp_detail::StrWipe fields_wipe{auth_fields};
        if (hints.has_secondary_password) {
            if (!req.username.empty()) auth_fields += std::format("    <username>{}</username>\n", otp_detail::escape_xml(req.username));
            if (!req.password.empty()) auth_fields += std::format("    <password>{}</password>\n", esc_pw);
            auth_fields += std::format("    <secondary_password>{}</secondary_password>\n", esc_otp);
        } else {
            if (!req.username.empty()) auth_fields += std::format("    <username>{}</username>\n", otp_detail::escape_xml(req.username));
            auth_fields += std::format("    <answer>{}</answer>\n", esc_otp);
        }
        std::string body = std::format(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<config-auth client=\"vpn\" type=\"auth-reply\">\n"
            "  <version who=\"vpn\">{}</version>\n"
            "  <group-access>{}</group-access>\n"
            "{}"
            "  <auth>\n"
            "{}"
            "  </auth>\n"
            "</config-auth>\n",
            otp_detail::escape_xml(req.user_agent), otp_detail::escape_xml(req.group), opaque_block, auth_fields);
        otp_detail::StrWipe body_wipe{body};
        std::string extra_headers;
        if (req.client_cert_auth) {
            extra_headers += "X-Support-HTTP-Auth: true\r\n";
            if (!req.client_cert_fingerprint_hex.empty())
                extra_headers += std::format("X-Client-Cert-SHA256: {}\r\n", req.client_cert_fingerprint_hex);
        }
        return std::format(
            "POST / HTTP/1.1\r\n"
            "Host: {}\r\n"
            "User-Agent: {}\r\n"
            "X-Aggregate-Auth: 1\r\n"
            "X-Transcend-Version: 1\r\n"
            "{}"
            "Content-Type: application/xml; charset=utf-8\r\n"
            "Content-Length: {}\r\n"
            "Connection: close\r\n"
            "\r\n"
            "{}",
            host, req.user_agent, extra_headers, body.size(), body);
    }
}
