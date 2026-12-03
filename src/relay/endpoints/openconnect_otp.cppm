// RFC 4226 HOTP / RFC 6238 TOTP generator and XML auth form helpers for OpenConnect.
export module relay.endpoints.openconnect_otp;
import std;
import config.endpoint_types;
import crypto;
import encoding.hex;
import openconnect.types;
import openconnect.auth;
import rulefile;

export namespace relay::endpoints {
    enum class OtpHash : std::uint8_t { sha1, sha256, sha512 };

    struct OtpConfig {
        config::OpenConnectTokenMode mode = config::OpenConnectTokenMode::none;
        OtpHash hash = OtpHash::sha1;
        std::vector<std::uint8_t> secret;
        std::uint8_t digits = 6;
        std::uint32_t period_s = 30;
        std::uint64_t counter = 0;
        std::string counter_file;

        OtpConfig() = default;
        ~OtpConfig() { crypto::cleanse(secret); }
        OtpConfig(OtpConfig const&) = default;
        auto operator=(OtpConfig const& o) -> OtpConfig& {
            if (this != &o) { crypto::cleanse(secret); mode = o.mode; hash = o.hash; secret = o.secret; digits = o.digits; period_s = o.period_s; counter = o.counter; counter_file = o.counter_file; }
            return *this;
        }
        OtpConfig(OtpConfig&& o) noexcept : mode(std::exchange(o.mode, config::OpenConnectTokenMode::none)), hash(o.hash), secret(std::move(o.secret)), digits(o.digits), period_s(o.period_s), counter(o.counter), counter_file(std::move(o.counter_file)) {}
        auto operator=(OtpConfig&& o) noexcept -> OtpConfig& {
            if (this != &o) { crypto::cleanse(secret); mode = std::exchange(o.mode, config::OpenConnectTokenMode::none); hash = o.hash; secret = std::move(o.secret); digits = o.digits; period_s = o.period_s; counter = o.counter; counter_file = std::move(o.counter_file); }
            return *this;
        }
        [[nodiscard]] auto active() const noexcept -> bool { return mode != config::OpenConnectTokenMode::none && !secret.empty(); }
    };

    struct AuthFormHints { bool has_password = false, has_secondary_password = false, has_answer = false, looks_like_otp_prompt = false; };

    namespace otp_detail {
        struct StrWipe { std::string& s; ~StrWipe() { if (!s.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size())); } };
        [[nodiscard]] inline auto is_ws(char c) noexcept -> bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
        [[nodiscard]] inline auto is_word_char(char c) noexcept -> bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; }
        [[nodiscard]] inline auto is_xml_name_char(char c) noexcept -> bool { return is_word_char(c) || c == ':' || c == '.'; }
        [[nodiscard]] inline auto trim_ws(std::string_view sv) noexcept -> std::string_view { while (!sv.empty() && is_ws(sv.front())) sv.remove_prefix(1); while (!sv.empty() && is_ws(sv.back())) sv.remove_suffix(1); return sv; }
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
        [[nodiscard]] inline auto has_word_icase(std::string_view hay, std::string_view needle) noexcept -> bool {
            if (needle.empty() || hay.size() < needle.size()) return false;
            for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
                if (!eq_icase(hay.substr(i, needle.size()), needle)) continue;
                if ((i == 0 || !is_word_char(hay[i - 1])) &&
                    (i + needle.size() == hay.size() || !is_word_char(hay[i + needle.size()]))) return true;
            }
            return false;
        }
        [[nodiscard]] inline auto text_has_otp_hint(std::string_view text) noexcept -> bool {
            return has_word_icase(text, "totp") || has_word_icase(text, "hotp") ||
                   has_word_icase(text, "otp") || has_word_icase(text, "token") ||
                   has_word_icase(text, "passcode") || has_word_icase(text, "verification code");
        }
        [[nodiscard]] inline auto parse_hash_name(std::string_view v) noexcept -> std::optional<OtpHash> {
            if (eq_icase(v, "sha1") || eq_icase(v, "sha-1")) return OtpHash::sha1;
            if (eq_icase(v, "sha256") || eq_icase(v, "sha-256")) return OtpHash::sha256;
            if (eq_icase(v, "sha512") || eq_icase(v, "sha-512")) return OtpHash::sha512;
            return std::nullopt;
        }
        [[nodiscard]] inline auto url_decode(std::string_view in) -> std::string {
            std::string out; out.reserve(in.size());
            for (std::size_t i = 0; i < in.size(); ++i) {
                if (in[i] == '%' && i + 2 < in.size()) {
                    unsigned byte = 0;
                    auto [end, ec] = std::from_chars(in.data() + i + 1, in.data() + i + 3, byte, 16);
                    if (ec == std::errc{} && end == in.data() + i + 3) { out.push_back(static_cast<char>(byte)); i += 2; continue; }
                }
                out.push_back(in[i]);
            }
            return out;
        }
        [[nodiscard]] inline auto escape_xml(std::string_view text) -> std::string {
            std::string out; out.reserve(text.size());
            for (char c : text) {
                switch (c) {
                case '&': out += "&amp;"; break; case '<': out += "&lt;"; break; case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break; case '\'': out += "&apos;"; break; default: out.push_back(c); break;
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

    // RFC 4648 Section 6 Base32 decoder (case-insensitive, ignores spaces/hyphens, strict '=' padding).
    [[nodiscard]] inline auto decode_base32_secret(std::string_view text) -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out; out.reserve((text.size() * 5u) / 8u + 1u);
        std::uint32_t buffer = 0; int bits = 0; std::size_t data_chars = 0, pad_chars = 0;
        auto fail = [&](char const* msg) -> std::expected<std::vector<std::uint8_t>, std::string> { crypto::cleanse(out); return std::unexpected(msg); };
        for (char ch : text) {
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') continue;
            if (ch == '=') { ++pad_chars; continue; }
            if (pad_chars > 0) return fail("invalid base32 OTP secret padding");
            std::uint32_t val = 0;
            if (ch >= 'A' && ch <= 'Z') val = static_cast<std::uint32_t>(ch - 'A');
            else if (ch >= 'a' && ch <= 'z') val = static_cast<std::uint32_t>(ch - 'a');
            else if (ch >= '2' && ch <= '7') val = static_cast<std::uint32_t>(ch - '2' + 26);
            else return fail("invalid base32 OTP secret character");
            ++data_chars; buffer = (buffer << 5) | val; bits += 5;
            if (bits >= 8) { bits -= 8; out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xffu)); }
        }
        if (data_chars == 0 || out.empty()) return fail("empty OTP secret");
        std::size_t const rem = data_chars % 8u;
        if (rem == 1u || rem == 3u || rem == 6u) return fail("invalid base32 OTP secret length");
        if (pad_chars > 0 && (rem == 0u || pad_chars != (8u - rem))) return fail("invalid base32 OTP secret padding length");
        if (bits > 0 && (buffer & ((std::uint32_t{1} << bits) - 1u)) != 0u) return fail("non-zero trailing base32 OTP padding bits");
        return out;
    }

    [[nodiscard]] inline auto decode_otp_secret_value(std::string_view raw) -> std::expected<std::vector<std::uint8_t>, std::string> {
        auto v = otp_detail::trim_ws(raw);
        if (v.empty()) return std::unexpected("empty OTP secret");
        if (v.size() > 4 && otp_detail::eq_icase(v.substr(0, 4), "hex:")) {
            auto hex = otp_detail::trim_ws(v.substr(4));
            if (hex.empty() || (hex.size() % 2) != 0) return std::unexpected("invalid hex OTP secret length");
            std::vector<std::uint8_t> out(hex.size() / 2);
            if (!encoding::hex_decode(hex, out)) { crypto::cleanse(out); return std::unexpected("invalid hex OTP secret"); }
            return out;
        }
        return decode_base32_secret(v);
    }

    // RFC 4226 HOTP with BoringSSL HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512.
    [[nodiscard]] inline auto generate_hotp(std::span<std::uint8_t const> secret, std::uint64_t counter,
                                            std::uint8_t digits = 6, OtpHash hash = OtpHash::sha1)
        -> std::expected<std::string, std::string> {
        if (secret.empty() || digits < 6 || digits > 8) return std::unexpected("invalid HOTP parameters");
        std::array<std::uint8_t, 8> msg{};
        for (int i = 7; i >= 0; --i) { msg[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(counter & 0xffu); counter >>= 8; }
        std::vector<std::uint8_t> mac;
        struct MacWipe { std::vector<std::uint8_t>& v; ~MacWipe() { crypto::cleanse(v); } } wipe{mac};
        if (hash == OtpHash::sha1) {
            auto ctx = crypto::HmacSha1Context::create(secret);
            if (!ctx || !ctx->update(msg)) return std::unexpected("HOTP HMAC-SHA1 failed");
            auto snap = ctx->snapshot();
            if (!snap) return std::unexpected("HOTP HMAC-SHA1 snapshot failed");
            mac.assign(snap->begin(), snap->end()); crypto::cleanse(*snap);
        } else {
            auto res = crypto::hmac(hash == OtpHash::sha512 ? crypto::Hash::sha512 : crypto::Hash::sha256, secret, msg);
            if (!res) return std::unexpected("HOTP HMAC failed");
            mac = std::move(*res);
        }
        if (mac.size() < 20) return std::unexpected("HOTP digest too short");
        std::size_t const off = static_cast<std::size_t>(mac.back() & 0x0fu);
        if (off + 4 > mac.size()) return std::unexpected("HOTP dynamic truncation out of bounds");
        std::uint32_t const bin_code = ((static_cast<std::uint32_t>(mac[off]) & 0x7fu) << 24) |
            (static_cast<std::uint32_t>(mac[off + 1]) << 16) | (static_cast<std::uint32_t>(mac[off + 2]) << 8) |
            static_cast<std::uint32_t>(mac[off + 3]);
        std::uint32_t mod = 1;
        for (std::uint8_t i = 0; i < digits; ++i) mod *= 10u;
        return std::format("{:0{}}", bin_code % mod, static_cast<unsigned>(digits));
    }

    // RFC 6238 TOTP with BoringSSL HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512.
    [[nodiscard]] inline auto generate_totp(std::span<std::uint8_t const> secret, std::int64_t unix_time_s,
                                            std::uint32_t period_s = 30, std::uint8_t digits = 6,
                                            OtpHash hash = OtpHash::sha1, std::int64_t t0_s = 0)
        -> std::expected<std::string, std::string> {
        if (period_s == 0 || unix_time_s < t0_s) return std::unexpected("invalid TOTP time or period");
        return generate_hotp(secret, static_cast<std::uint64_t>((unix_time_s - t0_s) / static_cast<std::int64_t>(period_s)), digits, hash);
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
            auto key = otp_detail::trim_ws(k), val = otp_detail::trim_ws(v);
            if (otp_detail::eq_icase(key, "secret")) {
                auto dec = decode_otp_secret_value(val);
                if (!dec) return std::unexpected(dec.error());
                crypto::cleanse(cfg.secret); cfg.secret = std::move(*dec);
            } else if (otp_detail::eq_icase(key, "algorithm") || otp_detail::eq_icase(key, "hash")) {
                auto h = otp_detail::parse_hash_name(val);
                if (!h) return std::unexpected("unsupported OTP hash algorithm");
                cfg.hash = *h;
            } else if (otp_detail::eq_icase(key, "digits")) {
                unsigned d = 0; auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), d);
                if (ec != std::errc{} || end != val.data() + val.size() || d < 6 || d > 8) return std::unexpected("OTP digits must be 6..8");
                cfg.digits = static_cast<std::uint8_t>(d);
            } else if (otp_detail::eq_icase(key, "period")) {
                std::uint32_t p = 0; auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), p);
                if (ec != std::errc{} || end != val.data() + val.size() || p == 0 || p > 3600) return std::unexpected("OTP period must be 1..3600");
                cfg.period_s = p;
            } else if (otp_detail::eq_icase(key, "counter")) {
                std::uint64_t c = 0; auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), c);
                if (ec != std::errc{} || end != val.data() + val.size()) return std::unexpected("invalid OTP counter");
                if (c == std::numeric_limits<std::uint64_t>::max()) return std::unexpected("HOTP counter exhausted");
                cfg.counter = c;
            }
            return {};
        };

        if (trimmed.size() > 10 && otp_detail::eq_icase(trimmed.substr(0, 10), "otpauth://")) {
            auto q = trimmed.find('?');
            if (q == std::string_view::npos || q + 1 >= trimmed.size()) return std::unexpected("invalid otpauth URI");
            auto type_part = trimmed.substr(10, q - 10);
            auto slash = type_part.find('/');
            auto uri_type = (slash == std::string_view::npos) ? type_part : type_part.substr(0, slash);
            if (mode == config::OpenConnectTokenMode::totp && !otp_detail::eq_icase(uri_type, "totp")) return std::unexpected("otpauth URI type does not match token-mode totp");
            if (mode == config::OpenConnectTokenMode::hotp && !otp_detail::eq_icase(uri_type, "hotp")) return std::unexpected("otpauth URI type does not match token-mode hotp");
            std::string_view query = trimmed.substr(q + 1);
            for (std::size_t pos = 0; pos < query.size(); ) {
                auto amp = query.find('&', pos);
                auto pair = (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
                pos = (amp == std::string_view::npos) ? query.size() : amp + 1;
                auto eq = pair.find('='); if (eq == std::string_view::npos) continue;
                std::string decoded_val = otp_detail::url_decode(pair.substr(eq + 1)); otp_detail::StrWipe wipe_val{decoded_val};
                if (auto ok = apply_param(pair.substr(0, eq), decoded_val); !ok) return std::unexpected(ok.error());
            }
            if (cfg.secret.empty()) return std::unexpected("otpauth URI missing secret parameter");
            return cfg;
        }
        if (trimmed.find('\n') != std::string_view::npos || trimmed.find('=') != std::string_view::npos) {
            bool has_kv = false;
            for (std::size_t pos = 0; pos < trimmed.size(); ) {
                auto nl = trimmed.find('\n', pos);
                auto line = otp_detail::trim_ws((nl == std::string_view::npos) ? trimmed.substr(pos) : trimmed.substr(pos, nl - pos));
                pos = (nl == std::string_view::npos) ? trimmed.size() : nl + 1;
                if (line.empty() || line.starts_with('#')) continue;
                auto eq = line.find('=');
                if (eq != std::string_view::npos && eq > 0) {
                    auto k = otp_detail::trim_ws(line.substr(0, eq));
                    if (otp_detail::eq_icase(k, "secret") || otp_detail::eq_icase(k, "algorithm") || otp_detail::eq_icase(k, "hash") ||
                        otp_detail::eq_icase(k, "digits") || otp_detail::eq_icase(k, "period") || otp_detail::eq_icase(k, "counter")) {
                        has_kv = true; if (auto ok = apply_param(k, line.substr(eq + 1)); !ok) return std::unexpected(ok.error());
                    }
                }
            }
            if (has_kv) { if (cfg.secret.empty()) return std::unexpected("OTP secret file missing secret="); return cfg; }
        }
        auto dec = decode_otp_secret_value(trimmed); if (!dec) return std::unexpected(dec.error());
        cfg.secret = std::move(*dec); return cfg;
    }

    [[nodiscard]] inline auto hotp_counter_file_path(std::string_view secret_file) -> std::string { return std::string(secret_file) + ".hotp.counter"; }
    [[nodiscard]] inline auto load_hotp_counter(std::string_view counter_path) -> std::expected<std::optional<std::uint64_t>, std::string> {
        std::error_code ec; auto st = std::filesystem::symlink_status(std::filesystem::path(counter_path), ec);
        if (ec == std::errc::no_such_file_or_directory || (!ec && !std::filesystem::exists(st))) return std::optional<std::uint64_t>{std::nullopt};
        auto f = rulefile::read_private_file(counter_path); if (!f) return std::unexpected(f.error());
        auto sv = otp_detail::trim_ws(std::string_view(f->bytes().data(), f->bytes().size()));
        if (sv.empty() || !std::ranges::all_of(sv, [](char c) { return c >= '0' && c <= '9'; })) return std::unexpected("malformed HOTP counter file");
        std::uint64_t val = 0; auto [end, pec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
        if (pec != std::errc{} || end != sv.data() + sv.size()) return std::unexpected("HOTP counter overflow");
        return std::optional<std::uint64_t>{val};
    }
    [[nodiscard]] inline auto save_hotp_counter(std::string_view counter_path, std::uint64_t next_counter) -> std::expected<void, std::string> { return rulefile::replace_file(counter_path, std::to_string(next_counter) + "\n"); }

    [[nodiscard]] inline auto advance_hotp_counter_locked(std::uint64_t& counter, std::string_view counter_path)
        -> std::expected<std::uint64_t, std::string> {
        std::uint64_t current = counter;
        if (!counter_path.empty()) {
            auto persisted = load_hotp_counter(counter_path);
            if (!persisted) return std::unexpected("reload HOTP counter: " + persisted.error());
            if (*persisted && **persisted > current) current = **persisted;
        }
        if (current == std::numeric_limits<std::uint64_t>::max()) return std::unexpected("HOTP counter exhausted");
        std::uint64_t const next = current + 1u;
        if (!counter_path.empty()) {
            if (auto saved = save_hotp_counter(counter_path, next); !saved)
                return std::unexpected("persist HOTP counter: " + saved.error());
        }
        counter = next;
        return current;
    }

    [[nodiscard]] inline auto next_hotp_counter(std::uint64_t& counter, std::string_view counter_path = {})
        -> std::expected<std::uint64_t, std::string> {
        std::optional<rulefile::ExclusiveFileLock> file_lock;
        if (!counter_path.empty()) {
            auto lk = rulefile::acquire_exclusive_file_lock(std::string(counter_path) + ".lock");
            if (!lk) return std::unexpected("lock HOTP counter: " + lk.error());
            file_lock.emplace(std::move(*lk));
        }
        return advance_hotp_counter_locked(counter, counter_path);
    }

    [[nodiscard]] inline auto try_next_hotp_counter(std::uint64_t& counter, std::string_view counter_path = {})
        -> std::expected<std::optional<std::uint64_t>, std::string> {
        std::optional<rulefile::ExclusiveFileLock> file_lock;
        if (!counter_path.empty()) {
            auto lk = rulefile::try_acquire_exclusive_file_lock(std::string(counter_path) + ".lock");
            if (!lk) return std::unexpected("lock HOTP counter: " + lk.error());
            if (!*lk) return std::optional<std::uint64_t>{std::nullopt};
            file_lock.emplace(std::move(**lk));
        }
        auto res = advance_hotp_counter_locked(counter, counter_path);
        return res ? std::expected<std::optional<std::uint64_t>, std::string>(*res) : std::unexpected(res.error());
    }

    [[nodiscard]] inline auto analyze_auth_form(std::string_view xml) noexcept -> AuthFormHints {
        if (xml.size() > 262144u) return {};
        AuthFormHints h{};
        std::array<std::string_view, 32> stack{};
        std::size_t depth = 0, active_form_depth = 0;
        bool saw_root = false, root_closed = false, saw_form = false, in_active_form = false;
        bool auth_excluded = false, in_active_auth = false;
        bool root_prompt_otp = false, auth_prompt_otp = false, active_auth_prompt_otp = false, form_prompt_otp = false;
        enum class FormScope : std::uint8_t { none, root, auth } form_scope = FormScope::none;
        auto eq = otp_detail::eq_icase;
        auto note_prompt = [&](std::string_view text) noexcept {
            if (depth < 2u || !eq(stack[0], "config-auth")) return;
            auto const last = stack[depth - 1u];
            if (!eq(last, "message") && !eq(last, "prompt")) return;
            if (!otp_detail::text_has_otp_hint(text)) return;
            if (in_active_form && depth == active_form_depth + 1u) form_prompt_otp = true;
            else if (depth == 2u) root_prompt_otp = true;
            else if (depth == 3u && eq(stack[1], "auth") && !auth_excluded) {
                auth_prompt_otp = true;
                if (in_active_auth) active_auth_prompt_otp = true;
            }
        };
        std::size_t i = 0;
        while (i < xml.size()) {
            if (xml[i] != '<') {
                auto next = xml.find('<', i);
                auto chunk = (next == xml.npos) ? xml.substr(i) : xml.substr(i, next - i);
                if (depth > 0) note_prompt(chunk);
                i = (next == xml.npos) ? xml.size() : next;
                continue;
            }
            if (xml.substr(i).starts_with("<!--")) { auto end = xml.find("-->", i + 4); if (end == xml.npos) return {}; i = end + 3; continue; }
            if (xml.substr(i).starts_with("<![CDATA[")) {
                auto end = xml.find("]]>", i + 9); if (end == xml.npos) return {};
                if (depth > 0) note_prompt(xml.substr(i + 9, end - (i + 9)));
                i = end + 3; continue;
            }
            if (i + 1 < xml.size() && xml[i + 1] == '?') { auto end = xml.find("?>", i + 2); if (end == xml.npos) return {}; i = end + 2; continue; }
            if (i + 1 < xml.size() && xml[i + 1] == '!') { auto end = xml.find('>', i + 2); if (end == xml.npos) return {}; i = end + 1; continue; }
            ++i;
            bool const closing = (i < xml.size() && xml[i] == '/'); if (closing) ++i;
            std::size_t const tag_start = i;
            while (i < xml.size() && otp_detail::is_xml_name_char(xml[i])) ++i;
            auto const tag = xml.substr(tag_start, i - tag_start);
            if (tag.empty()) return {};
            if (closing) {
                while (i < xml.size() && otp_detail::is_ws(xml[i])) ++i;
                if (i >= xml.size() || xml[i] != '>') return {};
                ++i;
                if (depth == 0 || !eq(stack[depth - 1u], tag)) return {};
                if (in_active_form && depth == active_form_depth) { in_active_form = false; active_form_depth = 0; }
                if (depth == 2u && eq(stack[1], "auth")) { auth_excluded = false; auth_prompt_otp = false; in_active_auth = false; }
                --depth; if (depth == 0) root_closed = true;
                continue;
            }
            bool self_closing = false, closed_tag = false, is_auth_excluded_attr = false;
            bool const direct_form_child = in_active_form && depth == active_form_depth;
            bool const is_form_input = direct_form_child && eq(tag, "input");
            bool const is_root_auth = saw_root && !root_closed && depth == 1u && eq(tag, "auth");
            if (direct_form_child && eq(tag, "secondary_password")) h.has_secondary_password = true;
            while (i < xml.size()) {
                while (i < xml.size() && otp_detail::is_ws(xml[i])) ++i;
                if (i >= xml.size()) return {};
                if (xml[i] == '>') { ++i; closed_tag = true; break; }
                if (xml[i] == '/' && i + 1 < xml.size() && xml[i + 1] == '>') { self_closing = closed_tag = true; i += 2; break; }
                std::size_t const astart = i;
                while (i < xml.size() && otp_detail::is_xml_name_char(xml[i])) ++i;
                auto const aname = xml.substr(astart, i - astart);
                if (aname.empty()) return {};
                while (i < xml.size() && otp_detail::is_ws(xml[i])) ++i;
                if (i >= xml.size() || xml[i] != '=') return {};
                ++i; while (i < xml.size() && otp_detail::is_ws(xml[i])) ++i;
                if (i >= xml.size() || (xml[i] != '"' && xml[i] != '\'')) return {};
                char const q = xml[i++]; auto const vstart = i; auto const vend = xml.find(q, i);
                if (vend == xml.npos) return {};
                auto const aval = xml.substr(vstart, vend - vstart); i = vend + 1;
                if (is_root_auth && eq(aname, "id")) {
                    auto const idv = otp_detail::trim_ws(aval);
                    if (eq(idv, "success") || eq(idv, "error") || eq(idv, "fail") || eq(idv, "failure")) is_auth_excluded_attr = true;
                } else if (is_form_input && eq(aname, "name")) {
                    auto const nv = otp_detail::trim_ws(aval);
                    if (eq(nv, "password")) h.has_password = true;
                    else if (eq(nv, "secondary_password")) h.has_secondary_password = true;
                    else if (eq(nv, "answer")) h.has_answer = true;
                } else if (is_form_input && (eq(aname, "label") || eq(aname, "placeholder"))) {
                    if (otp_detail::text_has_otp_hint(aval)) form_prompt_otp = true;
                }
            }
            if (!closed_tag) return {};
            if (!saw_root) {
                if (!eq(tag, "config-auth")) return {};
                saw_root = true; if (self_closing) root_closed = true; else stack[depth++] = tag;
                continue;
            }
            if (root_closed || depth >= stack.size()) return {};
            if (is_root_auth && !self_closing) { auth_excluded = is_auth_excluded_attr; auth_prompt_otp = false; in_active_auth = false; }
            bool const opens_active_form = !self_closing && !saw_form && eq(tag, "form") &&
                ((depth == 1u && eq(stack[0], "config-auth")) || (depth == 2u && eq(stack[0], "config-auth") && eq(stack[1], "auth") && !auth_excluded));
            if (opens_active_form) {
                saw_form = in_active_form = true; active_form_depth = depth + 1u;
                form_scope = (depth == 1u) ? FormScope::root : FormScope::auth;
                if (form_scope == FormScope::auth) { in_active_auth = true; active_auth_prompt_otp = auth_prompt_otp; }
            }
            if (!self_closing) stack[depth++] = tag;
        }
        if (!saw_root || !root_closed || depth != 0 || !saw_form) return {};
        if (h.has_secondary_password || h.has_answer || form_prompt_otp ||
            (form_scope == FormScope::root && root_prompt_otp) ||
            (form_scope == FormScope::auth && active_auth_prompt_otp))
            h.looks_like_otp_prompt = true;
        return h;
    }

    // Build an OpenConnect XML auth HTTP POST including optional secondary_password or answer OTP field.
    [[nodiscard]] inline auto build_otp_http_auth_request(std::string_view host, openconnect::AuthRequest const& req,
                                                          std::string_view otp_code, AuthFormHints const& hints) -> std::string {
        if (otp_code.empty() || (!hints.has_secondary_password && !hints.has_answer))
            return openconnect::build_http_auth_request(host, req, false);
        if (host.empty() || otp_detail::has_ctl_or_nul(host, false) || otp_detail::has_ctl_or_nul(req.user_agent, true) ||
            otp_detail::has_ctl_or_nul(req.username, true) || otp_detail::has_ctl_or_nul(req.group, true) ||
            req.password.find('\0') != std::string::npos || req.opaque.find('\0') != std::string::npos ||
            otp_detail::has_ctl_or_nul(otp_code, false) || otp_detail::has_ctl_or_nul(req.client_cert_fingerprint_hex, false))
            return {};
        std::string esc_pw = otp_detail::escape_xml(req.password), esc_otp = otp_detail::escape_xml(otp_code), auth_fields;
        otp_detail::StrWipe pw_wipe{esc_pw}, otp_wipe{esc_otp}, fields_wipe{auth_fields};
        if (!req.username.empty()) auth_fields += std::format("    <username>{}</username>\n", otp_detail::escape_xml(req.username));
        if ((hints.has_password || hints.has_secondary_password) && !req.password.empty())
            auth_fields += std::format("    <password>{}</password>\n", esc_pw);
        if (hints.has_secondary_password)
            auth_fields += std::format("    <secondary_password>{}</secondary_password>\n", esc_otp);
        if (hints.has_answer)
            auth_fields += std::format("    <answer>{}</answer>\n", esc_otp);
        std::string opaque_block = req.opaque.empty() ? std::string{} : std::format("  <opaque>{}</opaque>\n", req.opaque);
        std::string body = std::format(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\">\n"
            "  <version who=\"vpn\">{}</version>\n  <group-access>{}</group-access>\n{}  <auth>\n{}  </auth>\n</config-auth>\n",
            otp_detail::escape_xml(req.user_agent), otp_detail::escape_xml(req.group), opaque_block, auth_fields);
        otp_detail::StrWipe body_wipe{body};
        std::string extra_headers;
        if (req.client_cert_auth) {
            extra_headers += "X-Support-HTTP-Auth: true\r\n";
            if (!req.client_cert_fingerprint_hex.empty())
                extra_headers += std::format("X-Client-Cert-SHA256: {}\r\n", req.client_cert_fingerprint_hex);
        }
        return std::format(
            "POST / HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nX-Aggregate-Auth: 1\r\nX-Transcend-Version: 1\r\n"
            "{}Content-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            host, req.user_agent, extra_headers, body.size(), body);
    }
}
