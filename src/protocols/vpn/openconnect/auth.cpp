module openconnect.auth;
import std;
import crypto;

namespace openconnect {
    namespace {
        struct StrWipe {
            std::string& s;
            ~StrWipe() {
                if (!s.empty())
                    crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
            }
        };

        [[nodiscard]] auto is_ws(char c) noexcept -> bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
        [[nodiscard]] auto is_xml_name_char(char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '_' || c == '-' || c == ':' || c == '.';
        }
        [[nodiscard]] auto trim(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && is_ws(sv.front())) sv.remove_prefix(1);
            while (!sv.empty() && is_ws(sv.back())) sv.remove_suffix(1);
            return sv;
        }
        [[nodiscard]] auto eq_icase(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        }
        [[nodiscard]] auto is_supported_dtls12_cipher(std::string_view val) noexcept -> bool {
            return eq_icase(val, "ECDHE-RSA-AES256-GCM-SHA384") ||
                   eq_icase(val, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") ||
                   eq_icase(val, "ECDHE-RSA-AES128-GCM-SHA256") ||
                   eq_icase(val, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") ||
                   eq_icase(val, "ECDHE-RSA-CHACHA20-POLY1305") ||
                   eq_icase(val, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256");
        }
        [[nodiscard]] auto escape_xml(std::string_view text) -> std::string {
            std::string out; out.reserve(text.size());
            for (char c : text) {
                switch (c) {
                case '&': out += "&amp;"; break; case '<': out += "&lt;"; break; case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break; case '\'': out += "&apos;"; break; default: out.push_back(c); break;
                }
            }
            return out;
        }
        auto append_unescaped_xml(std::string& dst, std::string_view text) -> void {
            for (std::size_t i = 0; i < text.size(); ++i) {
                if (text[i] == '&') {
                    auto rest = text.substr(i);
                    if (rest.starts_with("&amp;")) { dst.push_back('&'); i += 4; continue; }
                    if (rest.starts_with("&lt;")) { dst.push_back('<'); i += 3; continue; }
                    if (rest.starts_with("&gt;")) { dst.push_back('>'); i += 3; continue; }
                    if (rest.starts_with("&quot;")) { dst.push_back('"'); i += 5; continue; }
                    if (rest.starts_with("&apos;")) { dst.push_back('\''); i += 5; continue; }
                }
                dst.push_back(text[i]);
            }
        }
        [[nodiscard]] auto has_ctl_or_nul(std::string_view sv, bool allow_sp_tab) noexcept -> bool {
            for (unsigned char c : sv) {
                if (c == '\r' || c == '\n' || c == '\0' || c == 0x7f) return true;
                if (c < 0x20 && !(allow_sp_tab && c == '\t')) return true;
                if (!allow_sp_tab && c == ' ') return true;
            }
            return false;
        }
        [[nodiscard]] auto parse_u16(std::string_view val, unsigned min_v, unsigned max_v) noexcept -> std::optional<std::uint16_t> {
            unsigned parsed = 0;
            auto [p, ec] = std::from_chars(val.data(), val.data() + val.size(), parsed);
            if (ec != std::errc{} || p != val.data() + val.size() || parsed < min_v || parsed > max_v) return std::nullopt;
            return static_cast<std::uint16_t>(parsed);
        }
        [[nodiscard]] auto parse_timer_s(std::string_view val) noexcept -> std::optional<std::uint16_t> {
            if (eq_icase(val, "disabled")) return std::uint16_t{0};
            return parse_u16(val, 0, 3600);
        }

        struct XmlAttr { std::string_view name; std::string_view value; };

        auto parse_open_tag_attrs(std::string_view xml, std::size_t& i, bool& self_closing,
                                  std::vector<XmlAttr>& attrs) -> bool {
            attrs.clear(); self_closing = false;
            while (i < xml.size()) {
                while (i < xml.size() && is_ws(xml[i])) ++i;
                if (i >= xml.size()) return false;
                if (xml[i] == '>') { ++i; return true; }
                if (xml[i] == '/' && i + 1 < xml.size() && xml[i + 1] == '>') { self_closing = true; i += 2; return true; }
                if (attrs.size() >= 32u) return false;
                std::size_t const ns = i;
                while (i < xml.size() && is_xml_name_char(xml[i])) ++i;
                auto const aname = xml.substr(ns, i - ns);
                if (aname.empty()) return false;
                while (i < xml.size() && is_ws(xml[i])) ++i;
                if (i >= xml.size() || xml[i] != '=') return false;
                ++i;
                while (i < xml.size() && is_ws(xml[i])) ++i;
                if (i >= xml.size() || (xml[i] != '"' && xml[i] != '\'')) return false;
                char const q = xml[i++];
                std::size_t const vs = i;
                auto const ve = xml.find(q, i);
                if (ve == xml.npos) return false;
                attrs.push_back(XmlAttr{aname, xml.substr(vs, ve - vs)});
                i = ve + 1;
            }
            return false;
        }
    }

    auto build_config_auth_xml(AuthRequest const& req) -> std::string {
        if (has_ctl_or_nul(req.user_agent, true) || has_ctl_or_nul(req.username, true) ||
            has_ctl_or_nul(req.group, true) || req.password.find('\0') != std::string::npos ||
            req.opaque.find('\0') != std::string::npos || has_ctl_or_nul(req.client_cert_fingerprint_hex, false))
            return {};
        std::string opaque_block = req.opaque.empty() ? std::string{} : std::format("  <opaque>{}</opaque>\n", req.opaque);
        if (req.client_cert_auth && req.username.empty() && req.password.empty()) {
            return std::format(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<config-auth client=\"vpn\" type=\"auth-reply\">\n"
                "  <version who=\"vpn\">{}</version>\n"
                "  <group-access>{}</group-access>\n"
                "{}"
                "  <auth/>\n"
                "</config-auth>\n",
                escape_xml(req.user_agent), escape_xml(req.group), opaque_block);
        }
        std::string escaped_pw = escape_xml(req.password);
        StrWipe pw_wipe{escaped_pw};
        return std::format(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<config-auth client=\"vpn\" type=\"auth-reply\">\n"
            "  <version who=\"vpn\">{}</version>\n"
            "  <group-access>{}</group-access>\n"
            "{}"
            "  <auth>\n"
            "    <username>{}</username>\n"
            "    <password>{}</password>\n"
            "  </auth>\n"
            "</config-auth>\n",
            escape_xml(req.user_agent), escape_xml(req.group), opaque_block,
            escape_xml(req.username), escaped_pw);
    }

    auto build_http_auth_request(std::string_view host, AuthRequest const& req, bool init_only) -> std::string {
        if (host.empty() || has_ctl_or_nul(host, false) || has_ctl_or_nul(req.user_agent, true) ||
            has_ctl_or_nul(req.client_cert_fingerprint_hex, false))
            return {};
        if (!init_only && (has_ctl_or_nul(req.username, true) || has_ctl_or_nul(req.group, true) ||
            req.password.find('\0') != std::string::npos || req.opaque.find('\0') != std::string::npos))
            return {};
        std::string body = init_only
            ? std::format(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<config-auth client=\"vpn\" type=\"init\">\n"
                "  <version who=\"vpn\">{}</version>\n"
                "  <device-id>linux-64</device-id>\n"
                "{}"
                "</config-auth>\n",
                escape_xml(req.user_agent),
                req.group.empty() ? std::string{} : std::format("  <group-access>{}</group-access>\n", escape_xml(req.group)))
            : build_config_auth_xml(req);
        StrWipe body_wipe{body};
        if (body.empty()) return {};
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

    auto parse_config_auth_response(std::string_view xml) -> std::expected<AuthResult, std::string> {
        if (xml.size() > 262144u) return std::unexpected("OpenConnect XML auth response too large");
        std::vector<std::string_view> stack;
        std::vector<XmlAttr> attrs;
        bool saw_root = false, root_closed = false, is_complete_type = false;
        bool has_client_cert_fail = false, has_auth_main = false;
        std::optional<std::string> session_token, session_id, banner, opaque;
        std::optional<std::size_t> opaque_content_start;

        auto direct_child = [&](std::string_view name) noexcept {
            return stack.size() == 2u && stack[0] == "config-auth" && stack[1] == name;
        };
        auto in_banner = [&]() noexcept {
            return (stack.size() == 2u && stack[0] == "config-auth" && stack[1] == "banner") ||
                   (stack.size() == 3u && stack[0] == "config-auth" && stack[1] == "auth" && stack[2] == "banner");
        };
        auto append_text = [&](std::string_view chunk, bool cdata) {
            if (direct_child("session-token")) {
                if (!session_token) session_token.emplace();
                if (cdata) session_token->append(chunk); else append_unescaped_xml(*session_token, chunk);
            } else if (direct_child("session-id")) {
                if (!session_id) session_id.emplace();
                if (cdata) session_id->append(chunk); else append_unescaped_xml(*session_id, chunk);
            } else if (in_banner()) {
                if (!banner) banner.emplace();
                if (cdata) banner->append(chunk); else append_unescaped_xml(*banner, chunk);
            }
        };

        std::size_t i = 0;
        while (i < xml.size()) {
            if (xml[i] != '<') {
                auto next = xml.find('<', i);
                auto chunk = (next == xml.npos) ? xml.substr(i) : xml.substr(i, next - i);
                if (!stack.empty()) append_text(chunk, false);
                else if (!trim(chunk).empty()) return std::unexpected("unexpected text outside <config-auth>");
                i = (next == xml.npos) ? xml.size() : next;
                continue;
            }
            if (xml.substr(i).starts_with("<!--")) {
                auto end = xml.find("-->", i + 4);
                if (end == xml.npos) return std::unexpected("unterminated XML comment");
                i = end + 3; continue;
            }
            if (xml.substr(i).starts_with("<![CDATA[")) {
                auto end = xml.find("]]>", i + 9);
                if (end == xml.npos) return std::unexpected("unterminated XML CDATA section");
                if (!stack.empty()) append_text(xml.substr(i + 9, end - (i + 9)), true);
                i = end + 3; continue;
            }
            if (i + 1 < xml.size() && xml[i + 1] == '?') {
                auto end = xml.find("?>", i + 2);
                if (end == xml.npos) return std::unexpected("unterminated XML processing instruction");
                i = end + 2; continue;
            }
            if (i + 1 < xml.size() && xml[i + 1] == '!') {
                auto end = xml.find('>', i + 2);
                if (end == xml.npos) return std::unexpected("unterminated XML declaration");
                i = end + 1; continue;
            }
            std::size_t const tag_open_pos = i;
            ++i;
            bool const closing = (i < xml.size() && xml[i] == '/');
            if (closing) ++i;
            std::size_t const ns = i;
            while (i < xml.size() && is_xml_name_char(xml[i])) ++i;
            auto const tag = xml.substr(ns, i - ns);
            if (tag.empty()) return std::unexpected("malformed XML tag name");
            if (closing) {
                while (i < xml.size() && is_ws(xml[i])) ++i;
                if (i >= xml.size() || xml[i] != '>') return std::unexpected("malformed XML closing tag");
                ++i;
                if (stack.empty() || stack.back() != tag) return std::unexpected("mismatched XML closing tag");
                if (stack.size() == 2u && stack[0] == "config-auth" && tag == "opaque" && opaque_content_start) {
                    if (!opaque) opaque = std::string(xml.substr(*opaque_content_start, tag_open_pos - *opaque_content_start));
                    opaque_content_start.reset();
                }
                stack.pop_back();
                if (stack.empty()) root_closed = true;
                continue;
            }
            bool self_closing = false;
            if (!parse_open_tag_attrs(xml, i, self_closing, attrs))
                return std::unexpected("malformed XML element attributes");
            if (!saw_root) {
                if (tag != "config-auth") return std::unexpected("missing <config-auth> root");
                saw_root = true;
                for (auto const& a : attrs)
                    if (a.name == "type" && trim(a.value) == "complete") is_complete_type = true;
                if (self_closing) root_closed = true;
                else stack.push_back(tag);
                continue;
            }
            if (root_closed) return std::unexpected("unexpected trailing XML element after </config-auth>");
            if (stack.size() >= 32u) return std::unexpected("OpenConnect XML nesting depth exceeded");
            bool const is_root_child = (stack.size() == 1u && stack[0] == "config-auth");
            bool const is_auth_child = (stack.size() == 2u && stack[0] == "config-auth" && stack[1] == "auth");
            if (is_root_child && tag == "auth") {
                for (auto const& a : attrs)
                    if (a.name == "id" && trim(a.value) == "main") has_auth_main = true;
            } else if ((is_root_child || is_auth_child) && tag == "client-cert-fail") {
                has_client_cert_fail = true;
            } else if (is_root_child && tag == "opaque" && !self_closing && !opaque_content_start) {
                opaque_content_start = i;
            }
            if (!self_closing) stack.push_back(tag);
        }
        if (!saw_root || !root_closed || !stack.empty())
            return std::unexpected("incomplete or missing <config-auth> root");

        AuthResult res;
        if (session_token) res.cookie = std::string(trim(*session_token));
        else if (session_id) res.cookie = std::string(trim(*session_id));
        if (banner) res.banner = std::string(trim(*banner));
        if (opaque) res.opaque = std::string(trim(*opaque));
        if (is_complete_type && !has_client_cert_fail) res.cert_auth_accepted = true;
        if (!res.cookie.empty() && has_ctl_or_nul(res.cookie, false))
            return std::unexpected("invalid control character in OpenConnect session token");
        if (res.opaque.find('\0') != std::string::npos)
            return std::unexpected("invalid NUL character in OpenConnect opaque field");
        if (!res.cookie.empty()) { res.authenticated = true; return res; }
        if (has_auth_main || !res.opaque.empty()) { res.needs_auth_reply = true; return res; }
        return std::unexpected("OpenConnect authentication failed or missing session-token");
    }

    auto build_cstp_connect_headers(std::string_view host, std::string_view cookie, std::uint16_t mtu,
                                    std::string_view dtls_master_secret_hex, std::string_view user_agent,
                                    bool offer_dtls13) -> std::string {
        (void)offer_dtls13;
        if (host.empty() || has_ctl_or_nul(host, false) || cookie.empty() || has_ctl_or_nul(cookie, true) ||
            has_ctl_or_nul(dtls_master_secret_hex, false) || has_ctl_or_nul(user_agent, true))
            return {};
        std::string_view dtls = dtls_master_secret_hex.empty() ? std::string_view{"supported"} : dtls_master_secret_hex;
        // Advertise ONLY exact DTLS 1.2 cipher suites implemented by DtlsTransport.
        constexpr std::string_view dtls_ciphers =
            "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256";
        return std::format(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nCookie: webvpn={}\r\n"
            "X-CSTP-Version: 1\r\nX-CSTP-MTU: {}\r\nX-CSTP-Base-MTU: {}\r\n"
            "X-CSTP-Accept-Encoding: identity\r\nX-DTLS-Accept-Encoding: identity\r\n"
            "X-DTLS-Master-Secret: {}\r\nX-DTLS12-CipherSuite: {}\r\n\r\n",
            host, user_agent, cookie, mtu, mtu, dtls, dtls_ciphers);
    }

    auto parse_cstp_connect_headers(std::string_view raw_headers) -> std::expected<AuthResult, std::string> {
        auto first_nl = raw_headers.find('\n');
        auto status_line = (first_nl == std::string_view::npos) ? raw_headers : raw_headers.substr(0, first_nl);
        if (!status_line.empty() && status_line.back() == '\r') status_line.remove_suffix(1);
        bool status_ok = (status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) &&
                         (status_line.size() == 12 || status_line[12] == ' ');
        if (!status_ok) return std::unexpected("CSTP CONNECT rejected");
        AuthResult res{.authenticated = true};
        bool saw_unsupported_dtls = false;
        std::size_t pos = (first_nl == std::string_view::npos) ? raw_headers.size() : first_nl + 1;
        while (pos < raw_headers.size()) {
            auto nl = raw_headers.find('\n', pos);
            auto line = (nl == std::string_view::npos) ? raw_headers.substr(pos) : raw_headers.substr(pos, nl - pos);
            pos = (nl == std::string_view::npos) ? raw_headers.size() : nl + 1;
            auto colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            auto key = trim(line.substr(0, colon));
            auto val = trim(line.substr(colon + 1));
            if (eq_icase(key, "X-CSTP-Address")) res.ipv4_address = std::string(val);
            else if (eq_icase(key, "X-CSTP-Netmask")) res.ipv4_netmask = std::string(val);
            else if (eq_icase(key, "X-CSTP-Address-IP6")) {
                if (auto slash = val.find('/'); slash != std::string_view::npos) {
                    unsigned p = 128;
                    auto pstr = val.substr(slash + 1);
                    auto [pend, ec] = std::from_chars(pstr.data(), pstr.data() + pstr.size(), p);
                    if (ec == std::errc{} && pend == pstr.data() + pstr.size() && p <= 128) {
                        res.ipv6_prefix = static_cast<std::uint8_t>(p);
                        res.has_ipv6_prefix = true;
                    }
                    val = val.substr(0, slash);
                }
                res.ipv6_address = std::string(val);
            } else if (eq_icase(key, "X-DTLS-Session-ID")) res.dtls_session_id = std::string(val);
            else if (eq_icase(key, "X-DTLS-App-ID")) res.dtls_app_id = std::string(val);
            else if (eq_icase(key, "X-DTLS12-CipherSuite") || eq_icase(key, "X-DTLS-CipherSuite")) {
                res.dtls_cipher = std::string(val);
                if (is_supported_dtls12_cipher(val)) {
                    res.dtls_version = DtlsVersion::dtls1_2;
                    saw_unsupported_dtls = false;
                } else {
                    res.dtls_version = DtlsVersion::none;
                    saw_unsupported_dtls = true;
                }
            } else if (eq_icase(key, "X-DTLS-Port")) {
                if (auto p = parse_u16(val, 1, 65535)) res.dtls_port = *p;
            } else if (eq_icase(key, "X-DTLS-MTU")) {
                if (auto m = parse_u16(val, 576, 9000)) res.dtls_mtu = *m;
            } else if (eq_icase(key, "X-DTLS-DPD")) {
                if (auto d = parse_timer_s(val)) res.dtls_dpd_s = *d;
            } else if (eq_icase(key, "X-DTLS-Keepalive")) {
                if (auto k = parse_timer_s(val)) res.dtls_keepalive_s = *k;
            } else if (eq_icase(key, "X-CSTP-MTU")) {
                if (auto m = parse_u16(val, 576, 9000)) { res.mtu = *m; res.has_mtu = true; }
            } else if (eq_icase(key, "X-CSTP-DPD")) {
                if (auto d = parse_timer_s(val)) res.dpd_s = *d;
            } else if (eq_icase(key, "X-CSTP-Keepalive")) {
                if (auto k = parse_timer_s(val)) res.keepalive_s = *k;
            } else if (eq_icase(key, "X-CSTP-DNS") && !val.empty()) {
                res.dns_servers.emplace_back(val);
            }
        }
        if (!saw_unsupported_dtls && res.dtls_version == DtlsVersion::none && !res.dtls_session_id.empty())
            res.dtls_version = DtlsVersion::dtls1_2;
        return res;
    }
}
