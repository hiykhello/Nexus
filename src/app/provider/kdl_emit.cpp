// Outbound KDL emitter (ordinary proxy protocols + delegation to L3 endpoint emitter).
module provider;
import std;
import utility.tls_fingerprint;
import provider.secret_file;
import :detail;

namespace provider::detail {
    namespace {
        auto is_ss2022_method(std::string_view m) noexcept -> bool {
            return m == "2022-blake3-aes-128-gcm" || m == "2022-blake3-aes-256-gcm" ||
                   m == "2022-blake3-chacha20-poly1305";
        }

        auto normalize_path_leading(std::string_view p) -> std::string {
            if (p.empty()) return {};
            return p.front() == '/' ? std::string(p) : "/" + std::string(p);
        }

        auto emit_tls_block(std::ostringstream& os, ParsedProxy const& p, DetailSecretWriter& write_secret,
                            std::string_view fallback_ca, bool allow_reality, bool allow_tls12,
                            bool allow_ech, bool allow_frag) -> std::expected<void, std::string> {
            auto sni = p.sni.empty() ? p.host : p.sni;
            os << "    tls {\n";
            os << "      server-name " << kdl_escape(sni) << '\n';
            bool using_reality = allow_reality && !p.reality_public_key.empty();
            if (using_reality) {
                if (!p.certificate_sha256.empty())
                    return std::unexpected("cannot combine Reality with certificate-sha256 on " + p.tag);
                auto pbk = normalize_reality_pbk(p.reality_public_key);
                if (!pbk) return std::unexpected("invalid Reality public-key on " + p.tag);
                os << "      reality {\n        public-key " << kdl_escape(*pbk) << '\n';
                if (!p.reality_short_id.empty()) {
                    auto sid = lower_ascii(p.reality_short_id);
                    if (sid.size() > 16 || sid.size() % 2 != 0 ||
                        !std::ranges::all_of(sid, [](char c) { return hex_val(c) >= 0; }))
                        return std::unexpected("invalid Reality short-id on " + p.tag);
                    os << "        short-id " << kdl_escape(sid) << '\n';
                }
                if (!p.reality_mldsa65_verify.empty())
                    os << "        mldsa65-verify " << kdl_escape(p.reality_mldsa65_verify) << '\n';
                os << "      }\n";
            } else {
                os << "      verify #true\n";
                if (!p.ca_pem.empty()) {
                    auto caf = write_secret(p.tag + "-ca", p.ca_pem);
                    if (!caf) return std::unexpected(caf.error());
                    os << "      ca-file " << kdl_escape(*caf) << '\n';
                } else if (!p.ca_file.empty()) {
                    if (!is_host_absolute_path(p.ca_file))
                        return std::unexpected("ca-file path must be absolute on " + p.tag + ": " + p.ca_file);
                    os << "      ca-file " << kdl_escape(p.ca_file) << '\n';
                } else if (!fallback_ca.empty()) {
                    os << "      ca-file " << kdl_escape(fallback_ca) << '\n';
                }
                if (!p.certificate_sha256.empty()) {
                    auto pins = normalize_sha256_pins(p.certificate_sha256, p.tag, "certificate-sha256");
                    if (!pins) return std::unexpected(pins.error());
                    os << "      certificate-sha256";
                    for (auto const& pin : *pins) os << ' ' << kdl_escape(pin);
                    os << '\n';
                }
            }
            bool using_tls12 = false;
            if (!p.fingerprint.empty()) {
                auto norm = utility::normalize_external_tls_fingerprint(p.fingerprint);
                if (!norm.empty() && (allow_tls12 || norm != "tls12")) {
                    os << "      fingerprint " << kdl_escape(norm) << '\n';
                    using_tls12 = (norm == "tls12");
                }
            }
            if (!p.alpn.empty() && p.protocol != ProxyProtocol::tuic) {
                std::vector<std::string_view> valid_alpn;
                for (auto const& a : p.alpn) {
                    if (!a.empty() && a.size() <= 255 && valid_alpn.size() < 16 &&
                        std::ranges::all_of(a, [](unsigned char c) { return c >= 33 && c <= 126; }) &&
                        !std::ranges::contains(valid_alpn, std::string_view(a)))
                        valid_alpn.push_back(a);
                }
                if (!valid_alpn.empty()) {
                    os << "      alpn";
                    for (auto a : valid_alpn) os << ' ' << kdl_escape(a);
                    os << '\n';
                }
            }
            if (allow_frag && (p.tls_fragment || p.tls_record_fragment)) {
                if (!p.tls_record_fragment) os << "      tls-fragment #true\n";
                else {
                    os << "      tls-fragment {\n";
                    if (!p.tls_fragment) os << "        enabled #false\n";
                    os << "        record-fragment #true\n      }\n";
                }
            }
            if (allow_ech && !using_reality && !using_tls12 && is_domain_hostname(sni)) {
                if (!p.ech_config_pem.empty()) {
                    auto ef = write_secret(p.tag + "-ech", p.ech_config_pem);
                    if (!ef) return std::unexpected(ef.error());
                    os << "      ech-config-file " << kdl_escape(*ef) << '\n';
                } else if (!p.ech_config_file.empty()) {
                    if (!is_host_absolute_path(p.ech_config_file))
                        return std::unexpected("ech-config-file path must be absolute on " + p.tag + ": " + p.ech_config_file);
                    os << "      ech-config-file " << kdl_escape(p.ech_config_file) << '\n';
                } else if (p.ech_dns) {
                    os << "      ech-dns #true\n";
                    if (!p.ech_query_server_name.empty() && is_domain_hostname(p.ech_query_server_name))
                        os << "      ech-query-server-name " << kdl_escape(p.ech_query_server_name) << '\n';
                }
            }
            os << "    }\n";
            return {};
        }

        auto emit_transport_block(std::ostringstream& os, ParsedProxy const& p, bool allow_xhttp) -> void {
            if (p.transport == "websocket" || p.transport == "httpupgrade") {
                os << "    transport " << kdl_escape(p.transport) << " {\n";
                if (!p.host_header.empty()) os << "      host " << kdl_escape(p.host_header) << '\n';
                if (!p.path.empty()) os << "      path " << kdl_escape(normalize_path_leading(p.path)) << '\n';
                if (p.transport == "websocket") {
                    if (p.ws_max_early_data > 0)
                        os << "      max-early-data " << std::min<std::uint32_t>(p.ws_max_early_data, 8192u) << '\n';
                    if (!p.ws_early_data_header_name.empty())
                        os << "      early-data-header-name " << kdl_escape(p.ws_early_data_header_name) << '\n';
                }
                os << "    }\n";
            } else if (p.transport == "grpc") {
                os << "    transport \"grpc\" {\n";
                auto sn = !p.service_name.empty() ? p.service_name : p.path;
                if (!sn.empty() && sn.front() == '/') sn.erase(sn.begin());
                if (!sn.empty()) os << "      service-name " << kdl_escape(sn) << '\n';
                if (!p.host_header.empty()) os << "      authority " << kdl_escape(p.host_header) << '\n';
                if (p.grpc_idle_timeout_ms > 0)
                    os << "      idle-timeout-ms " << std::min<std::uint32_t>(p.grpc_idle_timeout_ms, 3600000u) << '\n';
                if (p.grpc_ping_timeout_ms > 0)
                    os << "      ping-timeout-ms " << std::min<std::uint32_t>(p.grpc_ping_timeout_ms, 3600000u) << '\n';
                if (p.grpc_permit_without_stream) os << "      permit-without-stream #true\n";
                os << "    }\n";
            } else if (p.transport == "xhttp" && allow_xhttp) {
                os << "    transport \"xhttp\" {\n";
                if (!p.host_header.empty()) os << "      host " << kdl_escape(p.host_header) << '\n';
                if (!p.path.empty()) os << "      path " << kdl_escape(normalize_path_leading(p.path)) << '\n';
                if (p.xhttp_mode == "auto" || p.xhttp_mode == "stream-one" ||
                    p.xhttp_mode == "packet-up" || p.xhttp_mode == "stream-up")
                    os << "      mode " << kdl_escape(p.xhttp_mode) << '\n';
                os << "    }\n";
            }
        }

        auto emit_multiplex_block(std::ostringstream& os, ParsedProxy const& p)
            -> std::expected<void, std::string> {
            if (!p.mux_enabled) return {};
            auto mp = lower_ascii(p.mux_protocol);
            std::string_view proto;
            if (mp.empty() || mp == "smux" || mp == "smux-v2") proto = "smux-v2";
            else if (mp == "h2mux") proto = "h2mux";
            else return std::unexpected("unsupported multiplex protocol '" + mp + "' on " + p.tag);
            os << "    multiplex {\n      enabled #true\n      protocol " << kdl_escape(proto) << '\n';
            if (p.mux_max_connections >= 1 && p.mux_max_connections <= 4096)
                os << "      max-connections " << p.mux_max_connections << '\n';
            if (p.mux_min_streams >= 1 && p.mux_min_streams <= 65535)
                os << "      min-streams " << p.mux_min_streams << '\n';
            if (p.mux_max_streams >= 1 && p.mux_max_streams <= 65535)
                os << "      max-streams " << p.mux_max_streams << '\n';
            if (p.mux_padding) os << "      padding #true\n";
            if (p.mux_only_tcp) os << "      only-tcp #true\n";
            os << "    }\n";
            return {};
        }
    }

    auto emit_outbound_kdl_with_resolver(ParsedProxy const& p, DetailSecretWriter& write_secret,
                                         std::string_view fallback_ca, std::string_view resolved_domain_resolver)
        -> std::expected<std::string, std::string> {
        if (is_endpoint_protocol(p.protocol))
            return emit_endpoint_kdl(p, write_secret, fallback_ca, resolved_domain_resolver);
        std::string host = p.host;
        std::uint16_t port = p.port;
        if (p.protocol == ProxyProtocol::tor) {
            if (host.empty()) host = "127.0.0.1";
            if (port == 0) port = 9050;
        }
        if (host.empty() || port == 0) return std::unexpected("outbound missing server host or port: " + p.tag);
        auto proto_str = (p.protocol == ProxyProtocol::tor) ? std::string_view("socks5") : protocol_kdl_name(p.protocol);
        if ((p.protocol == ProxyProtocol::shadowsocks || p.protocol == ProxyProtocol::snell ||
             p.protocol == ProxyProtocol::tor) && !p.certificate_sha256.empty())
            return std::unexpected("certificate-sha256 is not supported for " + std::string(proto_str) + " on " + p.tag);
        std::ostringstream os;
        os << "  outbound " << kdl_escape(p.tag) << " type=" << kdl_escape(proto_str) << " {\n";
        if (!p.display_name.empty() && p.display_name != p.tag)
            os << "    display-name " << kdl_escape(p.display_name) << '\n';
        os << "    server host=" << kdl_escape(host) << " port=" << port << '\n';

        if (p.protocol == ProxyProtocol::vless) {
            if (p.secret.empty()) return std::unexpected("VLESS missing uuid: " + p.tag);
            auto uf = write_secret(p.tag + "-uuid", p.secret);
            if (!uf) return std::unexpected(uf.error());
            os << "    authentication {\n      uuid-file " << kdl_escape(*uf) << "\n    }\n";
            bool is_vision = (p.flow == "xtls-rprx-vision" && p.transport.empty());
            bool is_xhttp = (p.transport == "xhttp");
            bool has_enc = !p.vless_encryption.empty() && lower_ascii(p.vless_encryption) != "none";
            if (is_vision) os << "    flow \"xtls-rprx-vision\"\n";
            if (has_enc) os << "    encryption " << kdl_escape(p.vless_encryption) << '\n';
            if (p.tls_enabled || (!is_xhttp && !has_enc) || !p.reality_public_key.empty()) {
                if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca,
                        p.transport.empty() || is_xhttp,
                        !is_vision && p.reality_public_key.empty() && !is_xhttp, true, true); !ok)
                    return std::unexpected(ok.error());
            } else if (!p.certificate_sha256.empty()) {
                return std::unexpected("certificate-sha256 requires TLS on " + p.tag);
            }
            emit_transport_block(os, p, !is_vision);
            if (!is_vision && !is_xhttp) {
                if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
            }
        } else if (p.protocol == ProxyProtocol::trojan || p.protocol == ProxyProtocol::anytls) {
            if (p.secret.empty()) return std::unexpected("missing password on " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_escape(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, true, true, true); !ok)
                return std::unexpected(ok.error());
            emit_transport_block(os, p, false);
            if (p.protocol == ProxyProtocol::trojan) {
                if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
            }
        } else if (p.protocol == ProxyProtocol::shadowtls) {
            if (p.secret.empty()) return std::unexpected("ShadowTLS missing password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_escape(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, false, true); !ok)
                return std::unexpected(ok.error());
            os << "    strict-tls13 " << (p.shadowtls_strict_tls13 ? "#true" : "#false") << '\n';
        } else if (p.protocol == ProxyProtocol::shadowsocks) {
            if (!is_ss2022_method(p.method))
                return std::unexpected("skipped legacy Shadowsocks cipher '" + p.method + "' on " + p.tag + " (Nexus supports SS-2022 only)");
            auto kf = write_secret(p.tag + "-sskey", p.secret);
            if (!kf) return std::unexpected(kf.error());
            os << "    method " << kdl_escape(p.method) << '\n';
            os << "    key-file " << kdl_escape(*kf) << '\n';
            if (p.uot) os << "    udp-over-tcp \"v2\"\n";
            if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
        } else if (p.protocol == ProxyProtocol::hysteria2) {
            if (p.secret.empty()) return std::unexpected("Hysteria2 missing password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_escape(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, true, false); !ok)
                return std::unexpected(ok.error());
            bool has_sal = lower_ascii(p.obfs) == "salamander" && !p.obfs_password.empty();
            if (has_sal || !p.hy2_ports.empty() || p.hy2_up_mbps > 0 || p.hy2_down_mbps > 0) {
                os << "    quic {\n";
                if (has_sal) {
                    auto sf = write_secret(p.tag + "-salamander", p.obfs_password);
                    if (!sf) return std::unexpected(sf.error());
                    os << "      salamander-password-file " << kdl_escape(*sf) << '\n';
                }
                if (!p.hy2_ports.empty()) {
                    os << "      ports " << kdl_escape(p.hy2_ports) << '\n';
                    if (p.hy2_hop_interval_ms >= 500 && p.hy2_hop_interval_ms <= 86400000)
                        os << "      hop-interval-ms " << p.hy2_hop_interval_ms << '\n';
                }
                if (p.hy2_up_mbps > 0)
                    os << "      send-bps " << std::min<std::uint64_t>(std::uint64_t(p.hy2_up_mbps) * 125000ull, 1000000000000ull) << '\n';
                if (p.hy2_down_mbps > 0)
                    os << "      receive-bps " << std::min<std::uint64_t>(std::uint64_t(p.hy2_down_mbps) * 125000ull, 1000000000000ull) << '\n';
                os << "    }\n";
            }
        } else if (p.protocol == ProxyProtocol::tuic) {
            if (p.username.empty() || p.secret.empty())
                return std::unexpected("TUIC requires both UUID and password: " + p.tag);
            auto uf = write_secret(p.tag + "-uuid", p.username);
            if (!uf) return std::unexpected(uf.error());
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      uuid-file " << kdl_escape(*uf)
               << "\n      password-file " << kdl_escape(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, true, false); !ok)
                return std::unexpected(ok.error());
            auto cc = lower_ascii(p.congestion_control);
            if (cc == "bbr" || cc == "cubic" || cc == "reno")
                os << "    congestion-control " << kdl_escape(cc) << '\n';
            auto urm = lower_ascii(p.udp_relay_mode);
            if (urm == "quic") os << "    udp-over-stream #true\n";
            else if (urm == "native") os << "    udp-over-stream #false\n";
        } else if (p.protocol == ProxyProtocol::snell) {
            if (p.secret.empty()) return std::unexpected("Snell missing PSK: " + p.tag);
            auto kf = write_secret(p.tag + "-psk", p.secret);
            if (!kf) return std::unexpected(kf.error());
            int ver = (p.snell_version == 6) ? 6 : 4;
            os << "    version " << ver << '\n';
            os << "    psk-file " << kdl_escape(*kf) << '\n';
            if (ver == 6) {
                if (!p.snell_userkey.empty()) {
                    auto ukf = write_secret(p.tag + "-userkey", p.snell_userkey);
                    if (!ukf) return std::unexpected(ukf.error());
                    os << "    user-file " << kdl_escape(*ukf) << '\n';
                }
                auto mode = lower_ascii(p.snell_mode);
                if (mode == "default" || mode == "unshaped" || mode == "unsafe-raw")
                    os << "    mode " << kdl_escape(mode) << '\n';
            } else {
                auto obfs = lower_ascii(p.obfs);
                if (obfs == "none" || obfs == "http" || obfs == "tls") {
                    os << "    obfs-mode " << kdl_escape(obfs) << '\n';
                    if ((obfs == "http" || obfs == "tls") && !p.host_header.empty())
                        os << "    obfs-host " << kdl_escape(p.host_header) << '\n';
                    if (obfs == "http" && !p.obfs_uri.empty())
                        os << "    obfs-uri " << kdl_escape(normalize_path_leading(p.obfs_uri)) << '\n';
                }
            }
            if (p.snell_reuse) os << "    reuse " << (*p.snell_reuse ? "#true" : "#false") << '\n';
            if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
        } else if (p.protocol == ProxyProtocol::naive) {
            if (p.username.empty() || p.secret.empty())
                return std::unexpected("NaiveProxy requires username and password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            bool h3 = (p.naive_protocol == "h3");
            os << "    protocol " << kdl_escape(h3 ? "h3" : "h2") << '\n';
            os << "    authentication username=" << kdl_escape(p.username) << " password-file=" << kdl_escape(*pf) << '\n';
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, !h3, true, !h3); !ok)
                return std::unexpected(ok.error());
            os << "    padding " << (p.padding ? "#true" : "#false") << '\n';
        } else if (p.protocol == ProxyProtocol::ssh) {
            if (p.certificate_sha256.empty())
                return std::unexpected("SSH requires host-key-sha256 pin (skipped " + p.tag + ")");
            auto fps = normalize_sha256_pins(p.certificate_sha256, p.tag, "host-key-sha256");
            if (!fps) return std::unexpected(fps.error());
            if (p.username.empty() || (p.secret.empty() && p.path.empty()))
                return std::unexpected("SSH missing user or credential: " + p.tag);
            os << "    user " << kdl_escape(p.username) << '\n';
            os << "    host-key-sha256";
            for (auto const& fp : *fps) os << ' ' << kdl_escape(fp);
            os << '\n';
            if (!p.path.empty()) {
                if (!p.path.contains("-----BEGIN ") || !p.path.contains('\n'))
                    return std::unexpected("rejected local private-key-file path from subscription on " + p.tag);
                auto kf = write_secret(p.tag + "-sshkey", p.path);
                if (!kf) return std::unexpected(kf.error());
                os << "    private-key-file " << kdl_escape(*kf) << '\n';
            } else {
                auto pf = write_secret(p.tag + "-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    password-file " << kdl_escape(*pf) << '\n';
            }
            if (p.method == "chacha20-poly1305@openssh.com" || p.method == "aes256-gcm@openssh.com" ||
                p.method == "aes128-gcm@openssh.com")
                os << "    cipher " << kdl_escape(p.method) << '\n';
        } else if (p.protocol == ProxyProtocol::socks5 || p.protocol == ProxyProtocol::http_connect ||
                   p.protocol == ProxyProtocol::tor) {
            if (p.protocol == ProxyProtocol::socks5 && p.tls_enabled)
                return std::unexpected("TLS over SOCKS5 is not supported on " + p.tag);
            if (!p.username.empty() && !p.secret.empty()) {
                auto pf = write_secret(p.tag + "-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication username=" << kdl_escape(p.username) << " password-file=" << kdl_escape(*pf) << '\n';
            }
            if (p.protocol == ProxyProtocol::socks5 && p.udp) os << "    udp #true\n";
            if (p.protocol == ProxyProtocol::http_connect && p.tls_enabled) {
                if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, true, true, true); !ok)
                    return std::unexpected(ok.error());
            } else if (p.protocol != ProxyProtocol::tor && !p.certificate_sha256.empty()) {
                return std::unexpected("certificate-sha256 requires TLS on " + p.tag);
            }
        }
        if (!p.detour.empty() && p.detour != p.tag) os << "    detour " << kdl_escape(p.detour) << '\n';
        if (!resolved_domain_resolver.empty())
            os << "    domain-resolver " << kdl_escape(resolved_domain_resolver) << '\n';
        os << "  }\n";
        return os.str();
    }
}

namespace provider {
    auto emit_outbound_kdl(ParsedProxy const& p, SecretWriter write_secret, std::string_view fallback_ca)
        -> std::expected<std::string, std::string> {
        return detail::emit_outbound_kdl_with_resolver(p, write_secret, fallback_ca, {});
    }
}
