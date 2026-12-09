// Stage 2 & Stage 3: Secure outbound, group, and chain KDL emission for workspace compiler.
module provider.workspace_compose;
import std;
import encoding.base64;
import encoding.hex;
import glaze;
import platform.ip_address;
import utility.tls_fingerprint;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto normalize_ssh_pin(std::string_view raw) -> std::optional<std::string> {
            auto s = trim(raw);
            if (s.starts_with("SHA256:") || s.starts_with("sha256:")) {
                auto rest = std::string(s.substr(7));
                if (auto dec = encoding::decode_base64_flexible(rest); dec && dec->size() == 32)
                    return "SHA256:" + rest;
            }
            return normalize_sha256(s);
        }

        auto leading_slash(std::string_view p) -> std::string {
            if (p.empty()) return "/";
            return p.front() == '/' ? std::string(p) : "/" + std::string(p);
        }

        auto is_ss2022(std::string_view m) noexcept -> bool {
            return m == "2022-blake3-aes-128-gcm" || m == "2022-blake3-aes-256-gcm" || m == "2022-blake3-chacha20-poly1305";
        }

        auto emit_physical_socket_opts(ComposeContext const& ctx, std::ostringstream& os,
                                       std::string_view server, std::string_view detour) -> void {
            if (!detour.empty() || is_loopback_host(server)) return;
            if (ctx.host.platform == "android") {
                if (!ctx.host.android.protect_socket_path.empty())
                    os << "    protect-path " << kdl_quote(ctx.host.android.protect_socket_path) << '\n';
            } else if (ctx.host.platform.starts_with("desktop-")) {
                if (!ctx.host.desktop.bind_interface.empty())
                    os << "    bind-interface " << kdl_quote(ctx.host.desktop.bind_interface) << '\n';
                if (!ctx.host.desktop.inet4_bind_address.empty())
                    os << "    inet4-bind-address " << kdl_quote(ctx.host.desktop.inet4_bind_address) << '\n';
                if (!ctx.host.desktop.inet6_bind_address.empty())
                    os << "    inet6-bind-address " << kdl_quote(ctx.host.desktop.inet6_bind_address) << '\n';
            }
        }

        auto emit_tls(ComposeContext& ctx, std::ostringstream& os, WorkspaceNode const& n, std::string_view tag,
                      bool allow_reality, bool allow_tls12, bool allow_kx, bool allow_ech, bool allow_fragment,
                      bool allow_rpk = false)
            -> std::expected<void, std::string> {
            auto const& t = n.tls;
            std::string sni = t.sni.empty() ? n.server : t.sni;
            os << "    tls {\n";
            os << "      server-name " << kdl_quote(sni) << '\n';
            bool using_reality = allow_reality && !t.reality_public_key.empty();
            if (using_reality) {
                auto pbk = normalize_reality_pbk(t.reality_public_key);
                if (!pbk) return std::unexpected("invalid Reality public_key on " + std::string(tag));
                os << "      reality {\n        public-key " << kdl_quote(*pbk) << '\n';
                if (!t.reality_short_id.empty()) {
                    auto sid = lower_ascii(t.reality_short_id);
                    if (sid.size() > 16 || sid.size() % 2 != 0 ||
                        !std::ranges::all_of(sid, [](char c) { return encoding::hex_value(c) >= 0; }))
                        return std::unexpected("invalid Reality short_id on " + std::string(tag));
                    os << "        short-id " << kdl_quote(sid) << '\n';
                }
                if (!t.reality_mldsa65_verify.empty())
                    os << "        mldsa65-verify " << kdl_quote(t.reality_mldsa65_verify) << '\n';
                os << "      }\n";
            } else if (allow_rpk && !n.extra.masque_remote_public_key.empty()) {
                os << "      verify #true\n";
                os << "      remote-public-key " << kdl_quote(n.extra.masque_remote_public_key) << '\n';
            } else {
                os << "      verify #true\n";
                if (!t.ca_pem.empty()) {
                    auto ca_path = ctx.write_hashed_secret("ca", t.ca_pem, ".pem");
                    if (!ca_path) return std::unexpected(ca_path.error());
                    os << "      ca-file " << kdl_quote(*ca_path) << '\n';
                } else if (!ctx.resolved_ca_file.empty()) {
                    os << "      ca-file " << kdl_quote(ctx.resolved_ca_file) << '\n';
                }
                std::vector<std::string> pins;
                for (auto const& raw_pin : t.cert_sha256) {
                    if (auto pin = normalize_sha256(raw_pin)) pins.push_back(std::move(*pin));
                    else return std::unexpected("invalid cert_sha256 pin on " + std::string(tag));
                }
                if (!pins.empty()) {
                    os << "      certificate-sha256";
                    for (auto const& pin : pins) os << ' ' << kdl_quote(pin);
                    os << '\n';
                }
            }
            if (allow_kx && !t.key_exchange.empty()) {
                if (auto kx = normalize_kx(t.key_exchange); !kx.empty())
                    os << "      key-exchange " << kdl_quote(kx) << '\n';
            }
            bool using_tls12 = false;
            if (!t.fingerprint.empty()) {
                auto norm = utility::normalize_external_tls_fingerprint(t.fingerprint);
                if (!norm.empty() && (allow_tls12 || norm != "tls12")) {
                    os << "      fingerprint " << kdl_quote(norm) << '\n';
                    using_tls12 = (norm == "tls12");
                }
            }
            if (!t.alpn.empty() && lower_ascii(n.protocol) != "tuic") {
                std::vector<std::string_view> valid_alpn;
                for (auto const& a : t.alpn) {
                    if (!a.empty() && a.size() <= 255 && valid_alpn.size() < 16 &&
                        std::ranges::all_of(a, [](unsigned char c) { return c >= 33 && c <= 126; }) &&
                        !std::ranges::contains(valid_alpn, std::string_view(a)))
                        valid_alpn.push_back(a);
                }
                if (!valid_alpn.empty()) {
                    os << "      alpn";
                    for (auto a : valid_alpn) os << ' ' << kdl_quote(a);
                    os << '\n';
                }
            }
            if (t.fragment || t.record_fragment) {
                if (!allow_fragment) {
                    ctx.warnings.push_back("tls.fragment ignored on non-TCP outbound " + std::string(tag));
                } else if (!t.record_fragment) {
                    os << "      tls-fragment #true\n";
                } else {
                    os << "      tls-fragment {\n";
                    if (!t.fragment) os << "        enabled #false\n";
                    os << "        record-fragment #true\n      }\n";
                }
            }
            if (allow_ech && !using_reality && !using_tls12 && is_valid_hostname(sni) && !platform::parse_ip_address(sni)) {
                auto em = lower_ascii(t.ech_mode);
                if (em == "dns") {
                    os << "      ech-dns #true\n";
                    if (auto qsn = trim(t.ech_query_server_name); !qsn.empty()) {
                        if (qsn.size() <= 253 && is_valid_hostname(qsn) && !platform::parse_ip_address(qsn))
                            os << "      ech-query-server-name " << kdl_quote(qsn) << '\n';
                        else ctx.warnings.push_back("ignored invalid ech_query_server_name on " + std::string(tag));
                    }
                } else if (!t.ech_config.empty() && (em.empty() || em == "config")) {
                    auto ef = ctx.write_hashed_secret("ech", t.ech_config, ".ech");
                    if (!ef) return std::unexpected(ef.error());
                    os << "      ech-config-file " << kdl_quote(*ef) << '\n';
                }
            }
            os << "    }\n";
            return {};
        }

        auto emit_finalmask(ComposeContext& ctx, std::ostringstream& os, WorkspaceNodeExtra const& ex,
                            std::string_view tag, bool udp_only) -> std::expected<void, std::string> {
            auto fm = lower_ascii(trim(ex.finalmask_type));
            if (fm.empty() || fm == "none") return {};
            auto param = trim(ex.finalmask_param);
            if (udp_only) {
                if (fm == "salamander") {
                    if (param.size() < 4) return std::unexpected("FinalMask salamander password must be >= 4 chars on " + std::string(tag));
                    auto pf = ctx.write_hashed_secret("fm-sal", param);
                    if (!pf) return std::unexpected(pf.error());
                    os << "    finalmask {\n      udp {\n        salamander password-file=" << kdl_quote(*pf) << "\n      }\n    }\n";
                } else if (fm == "dtls" || fm == "srtp" || fm == "utp" || fm == "wechat-video" || fm == "wireguard" || fm == "dns") {
                    os << "    finalmask {\n      udp {\n        header type=" << kdl_quote(fm);
                    if (fm == "dns" && !param.empty()) os << " domain=" << kdl_quote(param);
                    os << "\n      }\n    }\n";
                }
                return {};
            }
            if (fm == "http") {
                os << "    finalmask {\n      tcp {\n        header type=\"http\"";
                if (!param.empty()) os << " host=" << kdl_quote(param);
                os << "\n      }\n    }\n";
            } else if (fm == "fragment") {
                os << "    finalmask {\n      tcp {\n        fragment packets=\"tlshello\"";
                if (!param.empty()) os << " length=" << kdl_quote(param);
                os << "\n      }\n    }\n";
            }
            return {};
        }

        auto emit_transport(ComposeContext& ctx, std::ostringstream& os, WorkspaceTransport const& tr,
                            std::string_view tag, bool allow_xhttp) -> void {
            auto kind = lower_ascii(tr.type);
            if (kind == "ws") kind = "websocket";
            if (kind == "splithttp") kind = "xhttp";
            if (kind == "websocket" || kind == "httpupgrade") {
                os << "    transport " << kdl_quote(kind) << " {\n";
                if (!tr.host.empty()) os << "      host " << kdl_quote(tr.host) << '\n';
                if (!tr.path.empty()) os << "      path " << kdl_quote(leading_slash(tr.path)) << '\n';
                if (kind == "websocket") {
                    if (tr.max_early_data > 0)
                        os << "      max-early-data " << std::min<std::uint32_t>(tr.max_early_data, 8192u) << '\n';
                    if (auto hdr = trim(tr.early_data_header_name); !hdr.empty()) {
                        if (valid_ws_early_header(hdr)) os << "      early-data-header-name " << kdl_quote(hdr) << '\n';
                        else ctx.warnings.push_back("ignored invalid early_data_header_name on " + std::string(tag));
                    }
                }
                for (auto const& [k, v] : tr.headers)
                    if (!k.empty()) os << "      header " << kdl_quote(k) << ' ' << kdl_quote(v) << '\n';
                os << "    }\n";
            } else if (kind == "grpc") {
                os << "    transport \"grpc\" {\n";
                auto sn = !tr.service_name.empty() ? tr.service_name : tr.path;
                if (!sn.empty() && sn.front() == '/') sn.erase(sn.begin());
                if (!sn.empty()) os << "      service-name " << kdl_quote(sn) << '\n';
                auto auth = !tr.authority.empty() ? tr.authority : tr.host;
                if (!auth.empty()) os << "      authority " << kdl_quote(auth) << '\n';
                if (tr.grpc_idle_timeout_ms > 0)
                    os << "      idle-timeout-ms " << std::min<std::uint32_t>(tr.grpc_idle_timeout_ms, 3600000u) << '\n';
                if (tr.grpc_ping_timeout_ms > 0)
                    os << "      ping-timeout-ms " << std::min<std::uint32_t>(tr.grpc_ping_timeout_ms, 3600000u) << '\n';
                if (tr.grpc_permit_without_stream) os << "      permit-without-stream #true\n";
                os << "    }\n";
            } else if (kind == "xhttp" && allow_xhttp) {
                os << "    transport \"xhttp\" {\n";
                if (!tr.host.empty()) os << "      host " << kdl_quote(tr.host) << '\n';
                if (!tr.path.empty()) os << "      path " << kdl_quote(leading_slash(tr.path)) << '\n';
                auto xm = lower_ascii(tr.xhttp_mode);
                if (xm == "auto" || xm == "stream-one" || xm == "packet-up" || xm == "stream-up")
                    os << "      mode " << kdl_quote(xm) << '\n';
                auto xp = lower_ascii(tr.xhttp_protocol);
                if (xp == "h1" || xp == "h2" || xp == "h3")
                    os << "      protocol " << kdl_quote(xp) << '\n';
                for (auto const& [k, v] : tr.headers) {
                    auto lk = lower_ascii(k);
                    if (!lk.empty() && lk != "content-type")
                        os << "      header " << kdl_quote(lk) << ' ' << kdl_quote(v) << '\n';
                }
                os << "    }\n";
            }
        }

        auto emit_multiplex(std::ostringstream& os, WorkspaceMultiplex const& mux, std::string_view tag)
            -> std::expected<void, std::string> {
            if (!mux.enabled) return {};
            auto mp = lower_ascii(mux.protocol);
            std::string_view proto;
            if (mp.empty() || mp == "smux" || mp == "smux-v2") proto = "smux-v2";
            else if (mp == "h2mux") proto = "h2mux";
            else return std::unexpected("unsupported multiplex protocol '" + mp + "' on " + std::string(tag));
            os << "    multiplex {\n      enabled #true\n      protocol " << kdl_quote(proto) << '\n';
            if (mux.max_connections >= 1 && mux.max_connections <= 4096)
                os << "      max-connections " << mux.max_connections << '\n';
            if (mux.padding) os << "      padding #true\n";
            os << "    }\n";
            return {};
        }
    }

    auto outbound_is_xhttp_vless(WorkspaceOutbound const& ob) noexcept -> bool {
        if (ob.kind != "protocol") return false;
        auto pr = lower_ascii(ob.node.protocol);
        auto tr = lower_ascii(ob.node.transport.type);
        return pr == "vless" && (tr == "xhttp" || tr == "splithttp");
    }

    auto node_is_datagram_capable(WorkspaceNode const& n) noexcept -> bool {
        auto pr = lower_ascii(n.protocol);
        if (pr == "ssh" || pr == "naive" || pr == "shadowtls" || pr == "tor" ||
            pr == "http" || pr == "https" || pr == "http-connect")
            return false;
        if (pr == "shadowsocks" || pr == "ss") {
            auto pe = lower_ascii(n.packet_encoding);
            return pe == "uot" || pe == "v2" || pe == "native";
        }
        return true;
    }

    auto emit_node_outbound(ComposeContext& ctx, WorkspaceNode const& n, std::string_view tag,
                            std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        auto proto = lower_ascii(n.protocol);
        if (proto == "ss") proto = "shadowsocks";
        if (proto == "hy2") proto = "hysteria2";
        if (proto == "wg") proto = "wireguard";
        if (proto == "openvpn") proto = "openvpn-client";
        if (proto == "socks") proto = "socks5";
        if (proto == "http" || proto == "https") proto = "http-connect";
        if (proto == "vmess" || proto == "ssr" || proto == "shadowsocksr" || proto == "hysteria")
            return std::unexpected("unsupported legacy protocol '" + proto + "' on " + std::string(tag));
        if (is_workspace_endpoint_protocol(proto, n.extra.masque_mode))
            return emit_node_endpoint(ctx, n, proto, tag, display_name, detour);
        std::string server = n.server;
        std::uint16_t port = n.port;
        if (proto == "tor") {
            if (server.empty()) server = "127.0.0.1";
            if (port == 0) port = 9050;
        }
        if (server.empty() || port == 0)
            return std::unexpected("outbound missing server or port: " + std::string(tag));
        struct RollbackGuard {
            ComposeContext& c;
            ComposeContext::Checkpoint cp;
            bool ok = false;
            ~RollbackGuard() { if (!ok) c.rollback_to(cp); }
        } guard{ctx, ctx.checkpoint()};
        ctx.note_protect_host(server);

        std::ostringstream os;
        std::string_view emit_proto = (proto == "tor") ? std::string_view("socks5") : std::string_view(proto);
        os << "  outbound " << kdl_quote(tag) << " type=" << kdl_quote(emit_proto) << " {\n";
        if (auto dn = sanitize_display_label(display_name); !dn.empty()) os << "    display-name " << kdl_quote(dn) << '\n';
        os << "    server host=" << kdl_quote(server) << " port=" << port << '\n';

        if (proto == "vless") {
            auto uuid = !n.password.empty() ? n.password : n.username;
            if (uuid.empty()) return std::unexpected("VLESS missing uuid on " + std::string(tag));
            auto uf = ctx.write_hashed_secret("vless-uuid", uuid);
            if (!uf) return std::unexpected(uf.error());
            os << "    authentication {\n      uuid-file " << kdl_quote(*uf) << "\n    }\n";
            auto tr = lower_ascii(n.transport.type);
            if (tr == "tcp" || tr == "raw" || tr == "none") tr.clear();
            bool is_xhttp = (tr == "xhttp" || tr == "splithttp");
            bool is_h3 = is_xhttp && lower_ascii(n.transport.xhttp_protocol) == "h3";
            bool is_vision = (n.flow == "xtls-rprx-vision" && tr.empty());
            bool has_enc = !n.encryption.empty() && lower_ascii(n.encryption) != "none";
            if (is_vision) os << "    flow \"xtls-rprx-vision\"\n";
            if (has_enc) os << "    encryption " << kdl_quote(n.encryption) << '\n';
            auto pe = lower_ascii(n.packet_encoding);
            if (!is_vision && !is_xhttp && tr != "grpc" && (pe == "xudp" || pe == "packetaddr" || pe == "fixed"))
                os << "    packet-encoding " << kdl_quote(pe) << '\n';
            bool allow_reality = tr.empty() || (is_xhttp && !is_h3);
            if (n.tls.enabled || (!is_xhttp && !has_enc) || !n.tls.reality_public_key.empty() || is_h3) {
                if (auto ok = emit_tls(ctx, os, n, tag, allow_reality,
                        !is_vision && n.tls.reality_public_key.empty() && !is_xhttp, true, true, !is_h3); !ok)
                    return std::unexpected(ok.error());
            }
            emit_transport(ctx, os, n.transport, tag, !is_vision);
            if (!is_vision && !is_xhttp) {
                if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
            }
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, false); !ok) return std::unexpected(ok.error());
        } else if (proto == "trojan" || proto == "anytls") {
            if (n.password.empty()) return std::unexpected("missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, true, true, true, true); !ok) return std::unexpected(ok.error());
            emit_transport(ctx, os, n.transport, tag, false);
            if (proto == "trojan") {
                if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
            }
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, false); !ok) return std::unexpected(ok.error());
        } else if (proto == "shadowsocks") {
            if (!is_ss2022(n.method))
                return std::unexpected("unsupported legacy Shadowsocks cipher '" + n.method + "' on " + std::string(tag));
            if (n.password.empty()) return std::unexpected("Shadowsocks missing key on " + std::string(tag));
            auto kf = ctx.write_hashed_secret("sskey", n.password);
            if (!kf) return std::unexpected(kf.error());
            os << "    method " << kdl_quote(n.method) << '\n';
            os << "    key-file " << kdl_quote(*kf) << '\n';
            auto pe = lower_ascii(n.packet_encoding);
            if (pe == "uot" || pe == "v2") os << "    udp-over-tcp \"v2\"\n";
            else if (pe == "native") os << "    udp-mode \"native\"\n";
            if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
        } else if (proto == "hysteria2") {
            if (n.password.empty()) return std::unexpected("Hysteria2 missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("hy2-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false); !ok) return std::unexpected(ok.error());
            auto const& ex = n.extra;
            bool need_quic = !ex.hy2_salamander_password.empty() || !ex.hy2_ports.empty() || ex.hy2_up_mbps > 0 || ex.hy2_down_mbps > 0;
            if (need_quic) {
                os << "    quic {\n";
                if (!ex.hy2_salamander_password.empty()) {
                    auto sf = ctx.write_hashed_secret("hy2-sal", ex.hy2_salamander_password);
                    if (!sf) return std::unexpected(sf.error());
                    os << "      salamander-password-file " << kdl_quote(*sf) << '\n';
                }
                if (!ex.hy2_ports.empty()) {
                    os << "      ports " << kdl_quote(ex.hy2_ports) << '\n';
                    if (ex.hy2_hop_interval_ms >= 500 && ex.hy2_hop_interval_ms <= 86400000)
                        os << "      hop-interval-ms " << ex.hy2_hop_interval_ms << '\n';
                }
                if (ex.hy2_up_mbps > 0)
                    os << "      send-bps " << std::min<std::uint64_t>(std::uint64_t(ex.hy2_up_mbps) * 125000ull, 1000000000000ull) << '\n';
                if (ex.hy2_down_mbps > 0)
                    os << "      receive-bps " << std::min<std::uint64_t>(std::uint64_t(ex.hy2_down_mbps) * 125000ull, 1000000000000ull) << '\n';
                os << "    }\n";
            }
        } else if (proto == "tuic") {
            if (n.username.empty() || n.password.empty())
                return std::unexpected("TUIC requires uuid and password on " + std::string(tag));
            auto uf = ctx.write_hashed_secret("tuic-uuid", n.username);
            if (!uf) return std::unexpected(uf.error());
            auto pf = ctx.write_hashed_secret("tuic-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      uuid-file " << kdl_quote(*uf) << "\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false); !ok) return std::unexpected(ok.error());
            auto cc = lower_ascii(n.extra.tuic_congestion_control);
            if (cc == "bbr" || cc == "cubic" || cc == "reno") os << "    congestion-control " << kdl_quote(cc) << '\n';
            os << "    udp-over-stream " << (n.extra.tuic_udp_over_stream ? "#true" : "#false") << '\n';
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, true); !ok) return std::unexpected(ok.error());
        } else if (proto == "snell") {
            if (n.password.empty()) return std::unexpected("Snell missing PSK on " + std::string(tag));
            auto kf = ctx.write_hashed_secret("snell-psk", n.password);
            if (!kf) return std::unexpected(kf.error());
            int ver = (n.extra.snell_version == 6) ? 6 : 4;
            os << "    version " << ver << '\n';
            os << "    psk-file " << kdl_quote(*kf) << '\n';
            if (ver == 6) {
                if (!n.extra.snell_userkey.empty()) {
                    auto uk = ctx.write_hashed_secret("snell-user", n.extra.snell_userkey);
                    if (!uk) return std::unexpected(uk.error());
                    os << "    user-file " << kdl_quote(*uk) << '\n';
                }
                auto mode = lower_ascii(n.extra.snell_mode);
                if (mode == "default" || mode == "unshaped" || mode == "unsafe-raw")
                    os << "    mode " << kdl_quote(mode) << '\n';
            } else {
                auto obfs = lower_ascii(n.extra.snell_obfs);
                if (obfs == "none" || obfs == "http" || obfs == "tls") {
                    os << "    obfs-mode " << kdl_quote(obfs) << '\n';
                    if ((obfs == "http" || obfs == "tls") && !n.extra.snell_obfs_host.empty())
                        os << "    obfs-host " << kdl_quote(n.extra.snell_obfs_host) << '\n';
                    if (obfs == "http" && !n.extra.snell_obfs_uri.empty())
                        os << "    obfs-uri " << kdl_quote(leading_slash(n.extra.snell_obfs_uri)) << '\n';
                }
            }
            if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
        } else if (proto == "naive") {
            if (n.username.empty() || n.password.empty())
                return std::unexpected("NaiveProxy requires username and password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("naive-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            auto np = lower_ascii(n.extra.naive_protocol);
            bool h3 = (np == "h3" || np == "quic");
            os << "    protocol " << kdl_quote(h3 ? "h3" : "h2") << '\n';
            os << "    authentication username=" << kdl_quote(n.username) << " password-file=" << kdl_quote(*pf) << '\n';
            if (auto ok = emit_tls(ctx, os, n, tag, false, !h3, true, true, !h3); !ok) return std::unexpected(ok.error());
            os << "    padding #true\n";
        } else if (proto == "ssh") {
            std::vector<std::string> pins;
            for (auto const& raw : n.extra.ssh_host_key_sha256)
                if (auto p = normalize_ssh_pin(raw)) pins.push_back(std::move(*p));
            for (auto const& raw : n.tls.cert_sha256)
                if (auto p = normalize_ssh_pin(raw)) pins.push_back(std::move(*p));
            if (pins.empty() || n.username.empty() || n.password.empty())
                return std::unexpected("SSH requires user, credential and host_key_sha256 on " + std::string(tag));
            os << "    user " << kdl_quote(n.username) << '\n';
            os << "    host-key-sha256";
            for (auto const& p : pins) os << ' ' << kdl_quote(p);
            os << '\n';
            if (n.password.contains("-----BEGIN ")) {
                auto kf = ctx.write_hashed_secret("ssh-key", n.password);
                if (!kf) return std::unexpected(kf.error());
                os << "    private-key-file " << kdl_quote(*kf) << '\n';
            } else {
                auto pf = ctx.write_hashed_secret("ssh-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    password-file " << kdl_quote(*pf) << '\n';
            }
            if (n.method == "chacha20-poly1305@openssh.com" || n.method == "aes256-gcm@openssh.com" ||
                n.method == "aes128-gcm@openssh.com") os << "    cipher " << kdl_quote(n.method) << '\n';
        } else if (proto == "masque") {
            if (n.password.empty()) return std::unexpected("MASQUE requires bearer token on " + std::string(tag));
            auto bf = ctx.write_hashed_secret("masque-bearer", n.password);
            if (!bf) return std::unexpected(bf.error());
            std::string auth_host = !n.extra.masque_authority.empty() ? n.extra.masque_authority
                                                                      : (!n.tls.sni.empty() ? n.tls.sni : server);
            os << "    authority " << kdl_quote(auth_host) << '\n';
            os << "    authentication {\n      bearer-file " << kdl_quote(*bf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false, true); !ok) return std::unexpected(ok.error());
        } else if (proto == "socks5" || proto == "http-connect" || proto == "tor") {
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("proxy-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication username=" << kdl_quote(n.username) << " password-file=" << kdl_quote(*pf) << '\n';
            }
            if (proto == "socks5" && detour.empty()) os << "    udp #true\n";
            if (proto == "http-connect" && n.tls.enabled) {
                if (auto ok = emit_tls(ctx, os, n, tag, false, true, true, true, true); !ok) return std::unexpected(ok.error());
            }
        } else if (proto == "shadowtls") {
            if (n.password.empty()) return std::unexpected("ShadowTLS missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("stls-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, false, true); !ok) return std::unexpected(ok.error());
            os << "    strict-tls13 " << (n.extra.shadowtls_strict_tls13 ? "#true" : "#false") << '\n';
        } else {
            return std::unexpected("unsupported outbound protocol '" + proto + "' on " + std::string(tag));
        }

        if (!detour.empty()) os << "    detour " << kdl_quote(detour) << '\n';
        else emit_physical_socket_opts(ctx, os, server, detour);
        os << "  }\n";
        guard.ok = true;
        return os.str();
    }
}
