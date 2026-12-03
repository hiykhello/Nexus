// Workspace v2 L3 endpoint KDL emission (WireGuard, Tailscale, OpenVPN, OpenConnect, MASQUE).
module provider.workspace_compose;
import std;
import encoding.base64;
import encoding.hex;
import platform.ip_address;
import provider.secret_file;
import utility.tls_fingerprint;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto normalize_kx_ep(std::string_view raw) -> std::string_view {
            auto l = lower_ascii(raw);
            if (l == "x25519") return "x25519";
            if (l == "x25519-mlkem768" || l == "mlkem768") return "x25519-mlkem768";
            if (l == "x25519-mlkem768-only") return "x25519-mlkem768-only";
            return {};
        }

        auto normalize_sha256_ep(std::string_view raw) -> std::optional<std::string> {
            auto s = trim(raw);
            if (s.starts_with("sha256:") || s.starts_with("SHA256:")) s.remove_prefix(7);
            if (s.size() == 64 && std::ranges::all_of(s, [](char c) { return encoding::hex_value(c) >= 0; }))
                return lower_ascii(s);
            if (s.size() == 95) {
                for (std::size_t i = 0; i < 32; ++i) {
                    if (encoding::hex_value(s[i * 3]) < 0 || encoding::hex_value(s[i * 3 + 1]) < 0) return std::nullopt;
                    if (i < 31 && s[i * 3 + 2] != ':') return std::nullopt;
                }
                return std::string(s);
            }
            return std::nullopt;
        }

        auto parse_wg_reserved_ep(std::string_view raw) -> std::optional<std::array<std::uint8_t, 3>> {
            auto s = trim(raw);
            if (s.empty()) return std::nullopt;
            if (s.contains(',')) {
                std::array<std::uint8_t, 3> out{};
                std::size_t idx = 0;
                bool done = false;
                while (!s.empty() && idx < 3) {
                    auto comma = s.find(',');
                    auto tok = trim(s.substr(0, comma));
                    unsigned v = 0;
                    auto [e, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), v);
                    if (tok.empty() || ec != std::errc{} || e != tok.data() + tok.size() || v > 255) return std::nullopt;
                    out[idx++] = static_cast<std::uint8_t>(v);
                    if (comma == std::string_view::npos) { done = true; break; }
                    s.remove_prefix(comma + 1);
                }
                if (idx == 3 && done) return out;
                return std::nullopt;
            }
            if (auto dec = encoding::decode_base64_flexible(s); dec && dec->size() == 3) {
                return std::array<std::uint8_t, 3>{
                    static_cast<std::uint8_t>((*dec)[0]),
                    static_cast<std::uint8_t>((*dec)[1]),
                    static_cast<std::uint8_t>((*dec)[2])};
            }
            return std::nullopt;
        }

        auto leading_slash_ep(std::string_view p) -> std::string {
            if (p.empty()) return "/";
            return p.front() == '/' ? std::string(p) : "/" + std::string(p);
        }

        auto emit_ep_socket_opts(ComposeContext const& ctx, std::ostringstream& os,
                                 std::string_view server, std::string_view detour) -> void {
            if (!detour.empty() || (!server.empty() && is_loopback_host(server))) return;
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

        auto emit_ep_l3_opts(std::ostringstream& os, WorkspaceNodeExtra const& ex, std::string_view tag,
                             std::uint16_t mtu, std::uint16_t min_mtu, std::uint16_t max_mtu,
                             bool allow_on_demand) -> std::expected<void, std::string> {
            if (ex.endpoint_system) os << "    system #true\n";
            if (!ex.endpoint_interface_name.empty())
                os << "    interface-name " << kdl_quote(ex.endpoint_interface_name) << '\n';
            if (mtu >= min_mtu && mtu <= max_mtu) os << "    mtu " << mtu << '\n';
            if (ex.endpoint_on_demand && allow_on_demand) os << "    on-demand #true\n";
            if (!ex.l3_udp_mapping.empty()) {
                auto um = lower_ascii(trim(ex.l3_udp_mapping));
                if (um != "endpoint-independent" && um != "address-dependent" && um != "address-port-dependent")
                    return std::unexpected("invalid l3_udp_mapping '" + ex.l3_udp_mapping + "' on " + std::string(tag));
                os << "    udp-mapping " << kdl_quote(um) << '\n';
            }
            if (ex.l3_idle_timeout_s > 0) {
                if (ex.l3_idle_timeout_s < 10 || ex.l3_idle_timeout_s > 86400)
                    return std::unexpected("l3_idle_timeout_s must be in 10..86400 on " + std::string(tag));
                os << "    idle-timeout-s " << ex.l3_idle_timeout_s << '\n';
            }
            return {};
        }

        auto emit_ep_tls(ComposeContext& ctx, std::ostringstream& os, WorkspaceNode const& n,
                         std::string_view tag, bool allow_mtls, bool allow_ech, bool allow_rpk,
                         bool allow_frag, bool allow_tls12) -> std::expected<void, std::string> {
            auto const& t = n.tls;
            std::string sni = !t.sni.empty() ? t.sni : n.server;
            os << "    tls {\n";
            if (!sni.empty()) os << "      server-name " << kdl_quote(sni) << '\n';
            os << "      verify #true\n";
            bool has_rpk = allow_rpk && !n.extra.masque_remote_public_key.empty();
            if (has_rpk) {
                os << "      remote-public-key " << kdl_quote(n.extra.masque_remote_public_key) << '\n';
            } else {
                if (!t.ca_pem.empty()) {
                    auto ca_path = ctx.write_hashed_secret("ca", t.ca_pem, ".pem");
                    if (!ca_path) return std::unexpected(ca_path.error());
                    os << "      ca-file " << kdl_quote(*ca_path) << '\n';
                } else if (!ctx.resolved_ca_file.empty()) {
                    os << "      ca-file " << kdl_quote(ctx.resolved_ca_file) << '\n';
                }
                std::vector<std::string> pins;
                for (auto const& raw_pin : t.cert_sha256) {
                    if (auto pin = normalize_sha256_ep(raw_pin)) pins.push_back(std::move(*pin));
                    else return std::unexpected("invalid cert_sha256 pin on " + std::string(tag));
                }
                if (!pins.empty()) {
                    os << "      certificate-sha256";
                    for (auto const& pin : pins) os << ' ' << kdl_quote(pin);
                    os << '\n';
                }
            }
            if (allow_mtls) {
                if (t.client_cert_pem.empty() != t.client_key_pem.empty())
                    return std::unexpected("client_cert_pem and client_key_pem must be set together on " + std::string(tag));
                if (!t.client_cert_pem.empty()) {
                    auto cf = ctx.write_hashed_secret("client-cert", t.client_cert_pem, ".pem");
                    if (!cf) return std::unexpected(cf.error());
                    auto kf = ctx.write_hashed_secret("client-key", t.client_key_pem, ".pem");
                    if (!kf) return std::unexpected(kf.error());
                    os << "      client-cert-file " << kdl_quote(*cf) << '\n';
                    os << "      client-key-file " << kdl_quote(*kf) << '\n';
                }
            }
            if (!t.key_exchange.empty()) {
                if (auto kx = normalize_kx_ep(t.key_exchange); !kx.empty())
                    os << "      key-exchange " << kdl_quote(kx) << '\n';
            }
            if (!t.fingerprint.empty()) {
                auto norm = utility::normalize_external_tls_fingerprint(t.fingerprint);
                if (!norm.empty() && (allow_tls12 || norm != "tls12"))
                    os << "      fingerprint " << kdl_quote(norm) << '\n';
            }
            if (!t.alpn.empty()) {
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
            if (allow_frag && (t.fragment || t.record_fragment)) {
                if (!t.record_fragment) os << "      tls-fragment #true\n";
                else {
                    os << "      tls-fragment {\n";
                    if (!t.fragment) os << "        enabled #false\n";
                    os << "        record-fragment #true\n      }\n";
                }
            }
            if (allow_ech && !has_rpk && is_valid_hostname(sni) && !platform::parse_ip_address(sni)) {
                auto em = lower_ascii(t.ech_mode);
                if (em == "dns") {
                    os << "      ech-dns #true\n";
                    if (auto qsn = trim(t.ech_query_server_name); !qsn.empty() && qsn.size() <= 253 &&
                        is_valid_hostname(qsn) && !platform::parse_ip_address(qsn))
                        os << "      ech-query-server-name " << kdl_quote(qsn) << '\n';
                } else if (!t.ech_config.empty() && (em.empty() || em == "config")) {
                    auto ef = ctx.write_hashed_secret("ech", t.ech_config, ".ech");
                    if (!ef) return std::unexpected(ef.error());
                    os << "      ech-config-file " << kdl_quote(*ef) << '\n';
                }
            }
            os << "    }\n";
            return {};
        }

        struct ParsedWsRemote { std::string host; std::uint16_t port = 1194; std::string transport; };

        auto parse_ovpn_remote_str(std::string_view raw) -> std::optional<ParsedWsRemote> {
            auto s = trim(raw);
            if (s.empty()) return std::nullopt;
            std::string tr;
            if (auto slash = s.rfind('/'); slash != std::string_view::npos) {
                auto tail = lower_ascii(s.substr(slash + 1));
                if (tail == "udp" || tail == "tcp") { tr = std::move(tail); s = s.substr(0, slash); }
            }
            if (auto hp = platform::split_host_port(s, false))
                return ParsedWsRemote{std::string(hp->host), hp->port, std::move(tr)};
            return std::nullopt;
        }
    }

    auto is_workspace_endpoint_protocol(std::string_view proto, std::string_view masque_mode) noexcept -> bool {
        if (proto == "wireguard" || proto == "tailscale" || proto == "openvpn-client" ||
            proto == "openconnect" || proto == "masque-client")
            return true;
        return proto == "masque" && lower_ascii(masque_mode) == "connect-ip";
    }

    auto emit_node_endpoint(ComposeContext& ctx, WorkspaceNode const& n, std::string_view proto,
                            std::string_view tag, std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        std::string_view ep_type = (proto == "masque") ? std::string_view("masque-client") : proto;
        struct RollbackGuard {
            ComposeContext& c;
            ComposeContext::Checkpoint cp;
            bool ok = false;
            ~RollbackGuard() { if (!ok) c.rollback_to(cp); }
        } guard{ctx, ctx.checkpoint()};

        std::ostringstream os;
        os << "  endpoint " << kdl_quote(tag) << " type=" << kdl_quote(ep_type) << " {\n";
        if (auto dn = sanitize_display_label(display_name); !dn.empty()) os << "    display-name " << kdl_quote(dn) << '\n';
        auto const& ex = n.extra;

        if (ep_type == "wireguard") {
            if (n.password.empty() || ex.wg_local_addresses.empty())
                return std::unexpected("WireGuard requires private key and local_addresses on " + std::string(tag));
            auto priv = ctx.write_hashed_secret("wg-priv", n.password);
            if (!priv) return std::unexpected(priv.error());
            bool multi_peer = ex.wg_peers.size() > 1 || (!ex.wg_peers.empty() && !ex.wg_peers[0].allowed_ips.empty());
            if (multi_peer) {
                os << "    private-key-file " << kdl_quote(*priv) << '\n';
                if (ex.wg_listen_port > 0) os << "    listen-port " << ex.wg_listen_port << '\n';
                for (auto const& addr : ex.wg_local_addresses)
                    if (!addr.empty()) os << "    local-address " << kdl_quote(addr) << '\n';
                if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.wg_mtu ? ex.wg_mtu : 1420, 68, 1500, detour.empty()); !ok)
                    return std::unexpected(ok.error());
                os << "    peers {\n";
                for (auto const& peer : ex.wg_peers) {
                    if (peer.server.empty() || peer.port == 0 || peer.public_key.empty())
                        return std::unexpected("WireGuard peer missing server, port, or public_key on " + std::string(tag));
                    ctx.note_protect_host(peer.server);
                    auto pub = ctx.write_hashed_secret("wg-pub", peer.public_key);
                    if (!pub) return std::unexpected(pub.error());
                    os << "      peer {\n        server host=" << kdl_quote(peer.server) << " port=" << peer.port
                       << "\n        peer-public-key-file " << kdl_quote(*pub) << '\n';
                    if (!peer.preshared_key.empty()) {
                        auto psk = ctx.write_hashed_secret("wg-psk", peer.preshared_key);
                        if (!psk) return std::unexpected(psk.error());
                        os << "        preshared-key-file " << kdl_quote(*psk) << '\n';
                    }
                    if (!peer.allowed_ips.empty()) {
                        os << "        allowed-ips";
                        for (auto const& cidr : peer.allowed_ips) if (!cidr.empty()) os << ' ' << kdl_quote(cidr);
                        os << '\n';
                    }
                    if (!peer.reserved.empty()) {
                        auto res = parse_wg_reserved_ep(peer.reserved);
                        if (!res) return std::unexpected("invalid WireGuard peer reserved bytes on " + std::string(tag));
                        os << "        reserved " << unsigned((*res)[0]) << ' ' << unsigned((*res)[1]) << ' ' << unsigned((*res)[2]) << '\n';
                    }
                    if (peer.keepalive_s > 0) os << "        keepalive-s " << peer.keepalive_s << '\n';
                    os << "      }\n";
                }
                os << "    }\n";
            } else {
                auto const& srv = !ex.wg_peers.empty() && !ex.wg_peers[0].server.empty() ? ex.wg_peers[0].server : n.server;
                auto port = !ex.wg_peers.empty() && ex.wg_peers[0].port ? ex.wg_peers[0].port : n.port;
                auto const& pubk = !ex.wg_peers.empty() && !ex.wg_peers[0].public_key.empty() ? ex.wg_peers[0].public_key : ex.wg_peer_public_key;
                auto const& pskv = !ex.wg_peers.empty() && !ex.wg_peers[0].preshared_key.empty() ? ex.wg_peers[0].preshared_key : ex.wg_preshared_key;
                auto const& resv = !ex.wg_peers.empty() && !ex.wg_peers[0].reserved.empty() ? ex.wg_peers[0].reserved : ex.wg_reserved;
                auto ka = !ex.wg_peers.empty() && ex.wg_peers[0].keepalive_s > 0 ? ex.wg_peers[0].keepalive_s : ex.wg_keepalive_s;
                if (srv.empty() || port == 0 || pubk.empty())
                    return std::unexpected("WireGuard missing server, port, or peer public key on " + std::string(tag));
                ctx.note_protect_host(srv);
                auto pub = ctx.write_hashed_secret("wg-pub", pubk);
                if (!pub) return std::unexpected(pub.error());
                os << "    server host=" << kdl_quote(srv) << " port=" << port << '\n';
                os << "    private-key-file " << kdl_quote(*priv) << '\n';
                os << "    peer-public-key-file " << kdl_quote(*pub) << '\n';
                if (!pskv.empty()) {
                    auto psk = ctx.write_hashed_secret("wg-psk", pskv);
                    if (!psk) return std::unexpected(psk.error());
                    os << "    preshared-key-file " << kdl_quote(*psk) << '\n';
                }
                if (ex.wg_listen_port > 0) os << "    listen-port " << ex.wg_listen_port << '\n';
                for (auto const& addr : ex.wg_local_addresses)
                    if (!addr.empty()) os << "    local-address " << kdl_quote(addr) << '\n';
                if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.wg_mtu ? ex.wg_mtu : 1420, 68, 1500, detour.empty()); !ok)
                    return std::unexpected(ok.error());
                if (!resv.empty()) {
                    auto res = parse_wg_reserved_ep(resv);
                    if (!res) return std::unexpected("invalid WireGuard reserved bytes on " + std::string(tag));
                    os << "    reserved " << unsigned((*res)[0]) << ' ' << unsigned((*res)[1]) << ' ' << unsigned((*res)[2]) << '\n';
                }
                if (ka > 0) os << "    keepalive-s " << ka << '\n';
            }
        } else if (ep_type == "tailscale") {
            if (!ex.ts_control_url.empty() &&
                (ex.ts_control_url.starts_with("https://") || ex.ts_control_url.starts_with("http://"))) {
                os << "    control-url " << kdl_quote(ex.ts_control_url) << '\n';
                auto rest = std::string_view(ex.ts_control_url).substr(ex.ts_control_url.find("://") + 3);
                rest = rest.substr(0, rest.find('/'));
                if (auto hp = platform::split_host_port(rest, false)) ctx.note_protect_host(hp->host);
                else ctx.note_protect_host(rest);
            }
            auto auth_key = !ex.ts_auth_key.empty() ? ex.ts_auth_key : n.password;
            if (!auth_key.empty()) {
                auto af = ctx.write_hashed_secret("ts-authkey", auth_key);
                if (!af) return std::unexpected(af.error());
                os << "    auth-key-file " << kdl_quote(*af) << '\n';
            }
            if (!ex.ts_state_dir.empty()) {
                if (!is_host_absolute_path(ex.ts_state_dir))
                    return std::unexpected("tailscale state_dir must be absolute on " + std::string(tag));
                os << "    state-dir " << kdl_quote(ex.ts_state_dir) << '\n';
            }
            if (!ex.ts_hostname.empty()) os << "    hostname " << kdl_quote(ex.ts_hostname) << '\n';
            if (ex.ts_ephemeral) os << "    ephemeral #true\n";
            if (ex.ts_accept_routes) os << "    accept-routes #true\n";
            if (!ex.ts_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : ex.ts_advertise_routes) os << ' ' << kdl_quote(r);
                os << '\n';
            }
            if (!ex.ts_exit_node.empty()) os << "    exit-node " << kdl_quote(ex.ts_exit_node) << '\n';
            os << "    exit-node-allow-lan-access " << (ex.ts_exit_node_allow_lan ? "#true" : "#false") << '\n';
            if (!n.tls.ca_pem.empty()) {
                auto cf = ctx.write_hashed_secret("ca", n.tls.ca_pem, ".pem");
                if (!cf) return std::unexpected(cf.error());
                os << "    ca-file " << kdl_quote(*cf) << '\n';
            } else if (!ctx.resolved_ca_file.empty()) {
                os << "    ca-file " << kdl_quote(ctx.resolved_ca_file) << '\n';
            }
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.wg_mtu >= 1280 ? ex.wg_mtu : 0, 1280, 1500, true); !ok)
                return std::unexpected(ok.error());
        } else if (ep_type == "openvpn-client") {
            std::vector<ParsedWsRemote> remotes;
            for (auto const& rs : ex.ovpn_remotes)
                if (auto pr = parse_ovpn_remote_str(rs)) remotes.push_back(std::move(*pr));
            std::string eff_tr = lower_ascii(ex.ovpn_transport);
            if (remotes.size() > 1) {
                os << "    servers {\n";
                for (auto const& r : remotes) {
                    ctx.note_protect_host(r.host);
                    os << "      server host=" << kdl_quote(r.host) << " port=" << r.port;
                    if (r.transport == "udp" || r.transport == "tcp")
                        os << " transport=" << kdl_quote(r.transport);
                    os << '\n';
                }
                os << "    }\n";
                if (ex.ovpn_remote_random) os << "    remote-random #true\n";
            } else {
                std::string host = !remotes.empty() ? remotes[0].host : n.server;
                std::uint16_t port = !remotes.empty() ? remotes[0].port : n.port;
                if (host.empty() || port == 0)
                    return std::unexpected("OpenVPN client missing server or port on " + std::string(tag));
                ctx.note_protect_host(host);
                os << "    server host=" << kdl_quote(host) << " port=" << port;
                if (remotes.size() == 1 && (remotes[0].transport == "udp" || remotes[0].transport == "tcp"))
                    os << " transport=" << kdl_quote(remotes[0].transport);
                os << '\n';
            }
            os << "    transport " << kdl_quote(eff_tr == "tcp" ? "tcp" : "udp") << '\n';
            if (!ex.ovpn_data_ciphers.empty()) {
                os << "    data-ciphers";
                for (auto const& c : ex.ovpn_data_ciphers) os << ' ' << kdl_quote(c);
                os << '\n';
            } else if (!ex.ovpn_cipher.empty()) {
                os << "    cipher " << kdl_quote(ex.ovpn_cipher) << '\n';
            }
            if (auto ok = emit_ep_tls(ctx, os, n, tag, true, false, false, true, true); !ok)
                return std::unexpected(ok.error());
            if (!ex.ovpn_static_key_pem.empty()) {
                auto sk = ctx.write_hashed_secret("ovpn-key", ex.ovpn_static_key_pem, ".pem");
                if (!sk) return std::unexpected(sk.error());
                os << "    static-key-file " << kdl_quote(*sk) << '\n';
                auto mode = ex.ovpn_tls_auth_mode.empty() ? std::string_view("tls-crypt") : std::string_view(ex.ovpn_tls_auth_mode);
                if (mode == "tls-auth" || mode == "tls-crypt" || mode == "tls-crypt-v2")
                    os << "    tls-auth-mode " << kdl_quote(mode) << '\n';
                if (ex.ovpn_key_direction && (*ex.ovpn_key_direction == -1 || *ex.ovpn_key_direction == 0 || *ex.ovpn_key_direction == 1))
                    os << "    key-direction " << *ex.ovpn_key_direction << '\n';
                if (ex.ovpn_tls_auth_sha1) os << "    tls-auth-sha1 #true\n";
            }
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("ovpn-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_quote(n.username)
                   << "\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            }
            if (ex.ovpn_keepalive_s > 0 && ex.ovpn_keepalive_s <= 3600) {
                os << "    keepalive " << ex.ovpn_keepalive_s;
                if (ex.ovpn_keepalive_timeout_s > 0) os << ' ' << ex.ovpn_keepalive_timeout_s;
                os << '\n';
            }
            if (ex.ovpn_mss_fix >= 576 && ex.ovpn_mss_fix <= 1500) os << "    mss-fix " << ex.ovpn_mss_fix << '\n';
            if (ex.ovpn_reneg_sec > 0 && ex.ovpn_reneg_sec <= 86400) os << "    reneg-sec " << ex.ovpn_reneg_sec << '\n';
            if (ex.ovpn_reneg_bytes > 0) os << "    reneg-bytes " << ex.ovpn_reneg_bytes << '\n';
            if (ex.ovpn_reneg_pkts > 0) os << "    reneg-pkts " << ex.ovpn_reneg_pkts << '\n';
            for (auto const& pf : ex.ovpn_pull_filters) {
                auto act = lower_ascii(trim(pf.action));
                if ((act != "accept" && act != "ignore" && act != "reject") || pf.prefix.empty())
                    return std::unexpected("OpenVPN pull-filter requires valid action and non-empty prefix on " + std::string(tag));
                os << "    pull-filter " << kdl_quote(act) << ' ' << kdl_quote(pf.prefix) << '\n';
            }
            if (ex.ovpn_route_no_pull) os << "    route-no-pull #true\n";
            if (ex.ovpn_explicit_exit_notify >= 1 && ex.ovpn_explicit_exit_notify <= 10)
                os << "    explicit-exit-notify " << unsigned(ex.ovpn_explicit_exit_notify) << '\n';
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.ovpn_mtu, 576, 1500, true); !ok)
                return std::unexpected(ok.error());
        } else if (ep_type == "openconnect") {
            if (n.server.empty() || n.port == 0)
                return std::unexpected("OpenConnect missing server or port on " + std::string(tag));
            bool has_mtls = !n.tls.client_cert_pem.empty() && !n.tls.client_key_pem.empty();
            bool has_up = !n.username.empty() && !n.password.empty();
            if (ex.oc_cookie.empty() && !has_up && !has_mtls)
                return std::unexpected("OpenConnect requires cookie, username+password, or client cert on " + std::string(tag));
            ctx.note_protect_host(n.server);
            os << "    server host=" << kdl_quote(n.server) << " port=" << n.port << '\n';
            if (auto ok = emit_ep_tls(ctx, os, n, tag, true, false, false, true, true); !ok)
                return std::unexpected(ok.error());
            bool has_tok = (ex.oc_token_mode == "totp" || ex.oc_token_mode == "hotp") && !ex.oc_token_secret.empty();
            if (has_up || !ex.oc_group.empty() || !ex.oc_cookie.empty() || has_tok) {
                os << "    authentication {\n";
                if (has_up) {
                    auto pf = ctx.write_hashed_secret("oc-pass", n.password);
                    if (!pf) return std::unexpected(pf.error());
                    os << "      username " << kdl_quote(n.username) << "\n      password-file " << kdl_quote(*pf) << '\n';
                }
                if (!ex.oc_group.empty()) os << "      group " << kdl_quote(ex.oc_group) << '\n';
                if (!ex.oc_cookie.empty()) {
                    auto cf = ctx.write_hashed_secret("oc-cookie", ex.oc_cookie);
                    if (!cf) return std::unexpected(cf.error());
                    os << "      cookie-file " << kdl_quote(*cf) << '\n';
                }
                if (has_tok) {
                    auto tf = ctx.write_hashed_secret("oc-token", ex.oc_token_secret);
                    if (!tf) return std::unexpected(tf.error());
                    os << "      token-mode " << kdl_quote(ex.oc_token_mode) << "\n      token-secret-file " << kdl_quote(*tf) << '\n';
                }
                os << "    }\n";
            }
            if (!ex.oc_dtls) os << "    dtls #false\n";
            if (!ex.oc_user_agent.empty()) os << "    user-agent " << kdl_quote(ex.oc_user_agent) << '\n';
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.oc_mtu, 576, 1500, true); !ok)
                return std::unexpected(ok.error());
        } else if (ep_type == "masque-client") {
            if (n.server.empty() || n.port == 0)
                return std::unexpected("MASQUE client missing server or port on " + std::string(tag));
            ctx.note_protect_host(n.server);
            os << "    server host=" << kdl_quote(n.server) << " port=" << n.port << '\n';
            auto auth_h = !ex.masque_authority.empty() ? ex.masque_authority : (!n.tls.sni.empty() ? n.tls.sni : n.server);
            os << "    authority " << kdl_quote(auth_h) << '\n';
            if (ex.masque_version >= 1 && ex.masque_version <= 3) os << "    version " << unsigned(ex.masque_version) << '\n';
            if (ex.masque_disable_version_fallback) os << "    disable-version-fallback #true\n";
            if (!ex.masque_path.empty()) os << "    path " << kdl_quote(leading_slash_ep(ex.masque_path)) << '\n';
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("masque-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_quote(n.username)
                   << "\n      password-file " << kdl_quote(*pf) << "\n    }\n";
            } else if (!n.password.empty()) {
                auto bf = ctx.write_hashed_secret("masque-bearer", n.password);
                if (!bf) return std::unexpected(bf.error());
                os << "    authentication {\n      bearer-file " << kdl_quote(*bf) << "\n    }\n";
            }
            if (auto ok = emit_ep_tls(ctx, os, n, tag, false, true, true, false, false); !ok)
                return std::unexpected(ok.error());
            for (auto const& la : ex.masque_local_addresses)
                if (!la.empty()) os << "    local-address " << kdl_quote(la) << '\n';
            if (!ex.masque_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : ex.masque_advertise_routes) os << ' ' << kdl_quote(r);
                os << '\n';
            }
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.masque_mtu, 1280, 1500, true); !ok)
                return std::unexpected(ok.error());
        }

        if (!detour.empty()) os << "    detour " << kdl_quote(detour) << '\n';
        else emit_ep_socket_opts(ctx, os, n.server, detour);
        os << "  }\n";
        guard.ok = true;
        return os.str();
    }
}
