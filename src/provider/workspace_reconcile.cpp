// Workspace v2 loader, ParsedProxy -> WorkspaceNode converter & single-TX dangling-reference reconciliation.
module provider.workspace_compose;
import std;
import glaze;
import provider.types;
import rules.regex;
import :detail;

namespace provider::ws_detail {
    namespace {
        struct SchemaProbe { int schema_version = 0; };

        auto ensure_v2_tags(Workspace& ws) -> void {
            std::unordered_set<std::string> used{"direct", "block"};
            for (auto const& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId && !g.tag.empty()) used.insert(g.tag);
            }
            for (auto& ob : ws.outbounds) {
                if (ob.tag.empty() || !is_clean_tag(ob.tag) || ob.tag == "direct" || ob.tag == "block" ||
                    ob.tag == "proxy" || !used.insert(ob.tag).second) {
                    std::string base_id = ob.id.empty() ? ob.name : ob.id;
                    std::string cand = make_collision_free_tag("ob_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("ob_", base_id + "#" + std::to_string(n));
                    ob.tag = std::move(cand);
                }
            }
            for (auto& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId) {
                    g.tag = std::string(kCanonicalProxyGroupTag);
                    if (g.name.empty()) g.name = "Proxy";
                    used.insert(g.tag);
                    continue;
                }
                if (g.tag.empty() || !is_clean_tag(g.tag) || g.tag == "direct" || g.tag == "block" ||
                    g.tag == "proxy" || !used.insert(g.tag).second) {
                    std::string base_id = g.id.empty() ? g.name : g.id;
                    std::string cand = make_collision_free_tag("grp_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("grp_", base_id + "#" + std::to_string(n));
                    g.tag = std::move(cand);
                }
            }
        }
    }

    auto ensure_canonical_proxy_group(Workspace& ws) -> void {
        auto it = std::ranges::find(ws.groups, kCanonicalProxyGroupId, &WorkspaceGroup::id);
        if (it == ws.groups.end()) {
            WorkspaceGroup gp{};
            gp.id = std::string(kCanonicalProxyGroupId);
            gp.tag = std::string(kCanonicalProxyGroupTag);
            gp.name = "Proxy";
            gp.mode = "selector";
            gp.filters.push_back({.subscription_id = "*"});
            ws.groups.insert(ws.groups.begin(), std::move(gp));
        } else {
            it->tag = std::string(kCanonicalProxyGroupTag);
            if (it->name.empty()) it->name = "Proxy";
        }
    }

    auto load_workspace_v2(std::string_view workspace_json) -> std::expected<Workspace, std::string> {
        if (workspace_json.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("workspace.json exceeds 8 MiB limit");
        SchemaProbe probe{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(probe, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
        if (probe.schema_version != 2)
            return std::unexpected(std::format(
                "unsupported workspace schema_version {} (only schema_version 2 is supported)", probe.schema_version));
        Workspace ws{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(ws, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
        ws.schema_version = 2;
        ensure_v2_tags(ws);
        if (ws.groups.empty() && !ws.outbounds.empty()) ensure_canonical_proxy_group(ws);
        if (ws.routing_schemes.empty()) {
            ws.routing_schemes.push_back({.id = "rs_default", .name = "Default", .default_target = std::string(kCanonicalProxyGroupId)});
        }
        if (ws.active_routing_scheme_id.empty() && !ws.routing_schemes.empty())
            ws.active_routing_scheme_id = ws.routing_schemes.front().id;
        return ws;
    }
}

namespace provider {
    using namespace ws_detail;

    namespace {
        auto proto_kdl_name(ProxyProtocol p) noexcept -> std::string_view {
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
            case ProxyProtocol::shadowtls: return "shadowtls";
            case ProxyProtocol::tor: return "tor";
            case ProxyProtocol::wireguard: return "wireguard";
            case ProxyProtocol::tailscale: return "tailscale";
            case ProxyProtocol::openvpn_client: return "openvpn-client";
            case ProxyProtocol::openconnect: return "openconnect";
            case ProxyProtocol::masque_client: return "masque-client";
            }
            return "vless";
        }

        struct CompiledFilter {
            std::string subscription_id;
            std::vector<rules::BoundedRegex> inc;
            std::vector<rules::BoundedRegex> exc;
            bool valid = true;
        };

        auto compile_group_filters(std::vector<WorkspaceGroupFilter> const& raw) -> std::vector<CompiledFilter> {
            std::vector<CompiledFilter> out;
            out.reserve(raw.size());
            for (auto const& f : raw) {
                CompiledFilter cf{.subscription_id = f.subscription_id};
                if (!f.include_regex.empty()) {
                    if (auto r = compile_filter_regex(f.include_regex)) cf.inc = std::move(*r);
                    else cf.valid = false;
                }
                if (cf.valid && !f.exclude_regex.empty()) {
                    if (auto r = compile_filter_regex(f.exclude_regex)) cf.exc = std::move(*r);
                    else cf.valid = false;
                }
                if (cf.valid) out.push_back(std::move(cf));
            }
            return out;
        }

        auto matches_compiled_filters(WorkspaceOutbound const& ob, std::vector<CompiledFilter> const& filters) -> bool {
            for (auto const& f : filters) {
                bool sub_ok = (f.subscription_id == "*" || f.subscription_id.empty()) ||
                              (f.subscription_id == "manual" && ob.subscription_id.empty()) ||
                              (ob.subscription_id == f.subscription_id);
                if (!sub_ok) continue;
                auto hay = !ob.name.empty() ? ob.name : ob.tag;
                if (!f.inc.empty() && !std::ranges::any_of(f.inc, [&](auto const& re) { return re.search(hay) || re.search(ob.tag); }))
                    continue;
                if (!f.exc.empty() && std::ranges::any_of(f.exc, [&](auto const& re) { return re.search(hay) || re.search(ob.tag); }))
                    continue;
                return true;
            }
            return false;
        }
    }

    auto parsed_proxy_to_workspace_node(ParsedProxy const& p) -> WorkspaceNode {
        WorkspaceNode n{};
        n.protocol = std::string(proto_kdl_name(p.protocol));
        n.server = p.host;
        n.port = p.port;
        n.username = p.username;
        if (p.protocol == ProxyProtocol::wireguard) n.password = p.wg_private_key;
        else if (p.protocol == ProxyProtocol::ssh && !p.path.empty()) n.password = p.path;
        else n.password = p.secret;
        n.method = p.method;
        n.flow = p.flow;
        if (p.protocol == ProxyProtocol::shadowsocks && p.uot) n.packet_encoding = "uot";
        n.tls.enabled = p.tls_enabled;
        n.tls.sni = p.sni;
        n.tls.fingerprint = p.fingerprint;
        n.tls.ca_pem = p.ca_pem;
        n.tls.alpn = p.alpn;
        n.tls.client_cert_pem = p.client_cert_pem;
        n.tls.client_key_pem = p.client_key_pem;
        n.tls.fragment = p.tls_fragment;
        n.tls.record_fragment = p.tls_record_fragment;
        if (p.protocol == ProxyProtocol::ssh) n.extra.ssh_host_key_sha256 = p.certificate_sha256;
        else n.tls.cert_sha256 = p.certificate_sha256;
        n.tls.reality_public_key = p.reality_public_key;
        n.tls.reality_short_id = p.reality_short_id;
        if (p.ech_dns) n.tls.ech_mode = "dns";
        else if (!p.ech_config_pem.empty()) { n.tls.ech_mode = "config"; n.tls.ech_config = p.ech_config_pem; }
        else if (!p.ech_config_file.empty()) { n.tls.ech_mode = "config"; n.tls.ech_config = p.ech_config_file; }
        n.tls.ech_query_server_name = p.ech_query_server_name;
        n.transport.type = p.transport;
        n.transport.host = p.host_header;
        n.transport.authority = p.host_header;
        n.transport.path = p.path;
        n.transport.service_name = p.service_name;
        n.transport.xhttp_mode = p.xhttp_mode;
        n.transport.max_early_data = p.ws_max_early_data;
        n.transport.early_data_header_name = p.ws_early_data_header_name;
        n.transport.grpc_idle_timeout_ms = p.grpc_idle_timeout_ms;
        n.transport.grpc_ping_timeout_ms = p.grpc_ping_timeout_ms;
        n.transport.grpc_permit_without_stream = p.grpc_permit_without_stream;
        n.multiplex.enabled = p.mux_enabled;
        n.multiplex.protocol = p.mux_protocol.empty() ? "smux-v2" : p.mux_protocol;
        n.multiplex.max_connections = p.mux_max_connections;
        n.multiplex.padding = p.mux_padding;
        n.extra.hy2_ports = p.hy2_ports;
        n.extra.hy2_hop_interval_ms = p.hy2_hop_interval_ms;
        n.extra.hy2_up_mbps = p.hy2_up_mbps;
        n.extra.hy2_down_mbps = p.hy2_down_mbps;
        if (lower_ascii(p.obfs) == "salamander") n.extra.hy2_salamander_password = p.obfs_password;
        n.extra.tuic_congestion_control = p.congestion_control;
        n.extra.tuic_udp_over_stream = (lower_ascii(p.udp_relay_mode) == "quic");
        n.extra.wg_peer_public_key = !p.wg_peer_public_key.empty() ? p.wg_peer_public_key
            : (!p.wg_peers.empty() ? p.wg_peers.front().public_key : std::string{});
        n.extra.wg_preshared_key = !p.wg_preshared_key.empty() ? p.wg_preshared_key
            : (!p.wg_peers.empty() ? p.wg_peers.front().preshared_key : std::string{});
        if (!p.wg_local_ipv4.empty()) n.extra.wg_local_addresses.push_back(p.wg_local_ipv4);
        if (!p.wg_local_ipv6.empty()) n.extra.wg_local_addresses.push_back(p.wg_local_ipv6);
        n.extra.wg_mtu = p.wg_mtu;
        if (p.wg_reserved != std::array<std::uint8_t, 3>{})
            n.extra.wg_reserved = std::format("{},{},{}", p.wg_reserved[0], p.wg_reserved[1], p.wg_reserved[2]);
        n.extra.naive_protocol = p.naive_protocol;
        n.extra.snell_version = p.snell_version;
        n.extra.snell_obfs = p.obfs;
        n.extra.snell_obfs_host = p.host_header;
        n.extra.snell_mode = p.snell_mode;
        n.extra.snell_userkey = p.snell_userkey;
        n.extra.shadowtls_strict_tls13 = p.shadowtls_strict_tls13;
        n.extra.endpoint_system = p.ep_system;
        n.extra.endpoint_interface_name = p.ep_interface_name;
        n.extra.endpoint_on_demand = p.ep_on_demand;
        n.extra.ts_control_url = p.ts_control_url;
        n.extra.ts_auth_key = p.ts_auth_key;
        n.extra.ts_state_dir = p.ts_state_dir;
        n.extra.ts_hostname = p.ts_hostname;
        n.extra.ts_ephemeral = p.ts_ephemeral;
        n.extra.ts_accept_routes = p.ts_accept_routes;
        n.extra.ts_exit_node = p.ts_exit_node;
        n.extra.ts_exit_node_allow_lan = p.ts_exit_node_allow_lan;
        n.extra.ts_advertise_routes = p.ts_advertise_routes;
        n.extra.ovpn_transport = p.ovpn_transport;
        n.extra.ovpn_cipher = p.ovpn_cipher;
        n.extra.ovpn_data_ciphers = p.ovpn_data_ciphers;
        n.extra.ovpn_tls_auth_mode = p.ovpn_tls_auth_mode;
        n.extra.ovpn_static_key_pem = p.ovpn_static_key_pem;
        n.extra.ovpn_key_direction = p.ovpn_key_direction;
        n.extra.ovpn_tls_auth_sha1 = p.ovpn_tls_auth_sha1;
        n.extra.ovpn_mtu = p.ovpn_mtu;
        n.extra.ovpn_mss_fix = p.ovpn_mss_fix;
        n.extra.ovpn_route_no_pull = p.ovpn_route_no_pull;
        n.extra.ovpn_reneg_sec = p.ovpn_reneg_sec;
        n.extra.ovpn_keepalive_s = p.ovpn_keepalive_s;
        n.extra.ovpn_keepalive_timeout_s = p.ovpn_keepalive_timeout_s;
        n.extra.ovpn_explicit_exit_notify = p.ovpn_explicit_exit_notify;
        for (auto const& rm : p.ovpn_remotes) {
            std::string ep = rm.host.contains(':') ? std::format("[{}]:{}", rm.host, rm.port)
                                                   : std::format("{}:{}", rm.host, rm.port);
            if (!rm.transport.empty()) { ep.push_back('/'); ep += rm.transport; }
            n.extra.ovpn_remotes.push_back(std::move(ep));
        }
        n.extra.oc_group = p.oc_group;
        n.extra.oc_cookie = p.oc_cookie;
        n.extra.oc_token_mode = p.oc_token_mode;
        n.extra.oc_token_secret = p.oc_token_secret;
        n.extra.oc_dtls = p.oc_dtls;
        n.extra.oc_user_agent = p.oc_user_agent;
        n.extra.oc_mtu = p.oc_mtu;
        n.extra.masque_authority = p.masque_authority;
        n.extra.masque_version = p.masque_version;
        n.extra.masque_path = p.masque_path;
        n.extra.masque_remote_public_key = p.masque_remote_public_key;
        n.extra.masque_local_addresses = p.masque_local_addresses;
        n.extra.masque_advertise_routes = p.masque_advertise_routes;
        n.extra.masque_mtu = p.masque_mtu;
        return n;
    }

    auto reconcile_workspace_references(Workspace& ws, std::vector<WorkspaceDiagnostic>& diagnostics,
                                        std::vector<std::string>& warnings) -> void {
        // 1. Validate leaf-only detour_target chains (fail-closed -> detour_broken, never bypass relay!)
        std::unordered_map<std::string, std::size_t> ob_idx;
        std::unordered_set<std::string> group_ids;
        ob_idx.reserve(ws.outbounds.size());
        for (std::size_t i = 0; i < ws.outbounds.size(); ++i) ob_idx.emplace(ws.outbounds[i].id, i);
        for (auto const& g : ws.groups) group_ids.insert(g.id);

        std::vector<int> color(ws.outbounds.size(), 0); // 0=unvisited, 1=visiting, 2=clean, 3=broken
        auto check_detour = [&](auto&& self, std::size_t idx) -> bool {
            if (color[idx] == 2) return true;
            if (color[idx] == 3) return false;
            auto& ob = ws.outbounds[idx];
            if (ob.detour_broken && ob.detour_target.empty()) { color[idx] = 3; return false; }
            auto dt = trim(ob.detour_target);
            if (dt.empty() || lower_ascii(dt) == "direct") {
                ob.detour_broken = false;
                color[idx] = 2;
                return true;
            }
            if (color[idx] == 1) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' detour_target forms a cycle";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            color[idx] = 1;
            auto norm = normalize_target_ref(dt);
            auto it = ob_idx.find(norm);
            if (it == ob_idx.end() || group_ids.contains(norm) || norm == "block" || it->second == idx) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' detour_target '" + ob.detour_target + "' missing or not a leaf outbound";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            if (!self(self, it->second)) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' depends on broken detour '" + ob.detour_target + "'";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            ob.detour_broken = false;
            color[idx] = 2;
            return true;
        };
        for (std::size_t i = 0; i < ws.outbounds.size(); ++i) (void)check_detour(check_detour, i);

        // Validate subscription default_detour_target fail-closed
        for (auto& sub : ws.subscriptions) {
            auto dt = trim(sub.default_detour_target);
            if (dt.empty() || lower_ascii(dt) == "direct") {
                sub.default_detour_broken = false;
                continue;
            }
            auto it = ob_idx.find(std::string(dt));
            bool alive = (it != ob_idx.end() && !ws.outbounds[it->second].detour_broken);
            sub.default_detour_broken = !alive;
            if (!alive) {
                std::string msg = "subscription '" + sub.id + "' default_detour_target '" + sub.default_detour_target + "' missing or broken";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", sub.id, std::move(msg)});
            }
        }

        std::unordered_set<std::string> alive_obs;
        alive_obs.reserve(ws.outbounds.size());
        for (auto const& ob : ws.outbounds) if (!ob.detour_broken) alive_obs.insert(ob.id);

        // 2. Compile group filters once & compute surviving members bottom-up
        std::vector<std::vector<CompiledFilter>> compiled(ws.groups.size());
        std::unordered_set<std::string> alive_groups;
        for (std::size_t i = 0; i < ws.groups.size(); ++i) {
            compiled[i] = compile_group_filters(ws.groups[i].filters);
            alive_groups.insert(ws.groups[i].id);
        }

        std::vector<std::vector<std::string>> surviving(ws.groups.size());
        for (;;) {
            bool changed = false;
            for (std::size_t i = 0; i < ws.groups.size(); ++i) {
                auto const& g = ws.groups[i];
                if (!alive_groups.contains(g.id)) continue;
                surviving[i].clear();
                std::unordered_set<std::string> seen;
                for (auto const& raw_m : g.static_members) {
                    auto m = normalize_target_ref(raw_m);
                    if (m.empty() || m == g.id) continue;
                    bool ok = (m == "direct" || m == "block" || alive_obs.contains(m) || alive_groups.contains(m));
                    if (ok && seen.insert(m).second) surviving[i].push_back(m);
                }
                if (!compiled[i].empty()) {
                    for (auto const& ob : ws.outbounds) {
                        if (ob.detour_broken || !matches_compiled_filters(ob, compiled[i])) continue;
                        if (seen.insert(ob.id).second) surviving[i].push_back(ob.id);
                    }
                }
                if (surviving[i].empty()) {
                    alive_groups.erase(g.id);
                    changed = true;
                }
            }
            if (!changed) break;
        }

        for (std::size_t i = 0; i < ws.groups.size(); ++i) {
            auto& g = ws.groups[i];
            std::erase_if(g.static_members, [&](std::string const& raw_m) {
                auto m = normalize_target_ref(raw_m);
                return m.empty() || m == g.id ||
                       !(m == "direct" || m == "block" || alive_obs.contains(m) || alive_groups.contains(m));
            });
            if (surviving[i].empty()) {
                g.selected_target.clear();
                std::string msg = "Empty group: " + (!g.name.empty() ? g.name : g.id);
                warnings.push_back(msg);
                diagnostics.push_back({"empty_group", g.id, std::move(msg)});
            } else {
                auto norm_sel = normalize_target_ref(g.selected_target);
                if (norm_sel.empty() || !std::ranges::contains(surviving[i], norm_sel))
                    g.selected_target = surviving[i].front();
                else
                    g.selected_target = norm_sel;
            }
        }

        // 3. Routing schemes: quarantine missing rule targets; default_target -> grp_proxy if alive else block + warn
        auto is_live_target = [&](std::string_view raw) -> bool {
            auto norm = normalize_target_ref(raw);
            return norm == "direct" || norm == "block" || alive_obs.contains(norm) || alive_groups.contains(norm);
        };
        bool proxy_alive = alive_groups.contains(std::string(kCanonicalProxyGroupId));
        for (auto& sc : ws.routing_schemes) {
            for (auto& r : sc.rules) {
                if (is_live_target(r.target)) {
                    r.target = normalize_target_ref(r.target);
                    r.target_missing = false;
                } else {
                    r.target_missing = true;
                    std::string msg = "routing rule '" + r.id + "' quarantined: missing target '" + r.target + "'";
                    warnings.push_back(msg);
                    diagnostics.push_back({"rule_quarantined", r.id, std::move(msg)});
                }
            }
            if (is_live_target(sc.default_target)) {
                sc.default_target = normalize_target_ref(sc.default_target);
            } else {
                std::string prev = sc.default_target;
                sc.default_target = proxy_alive ? std::string(kCanonicalProxyGroupId) : std::string("block");
                std::string msg = "routing scheme '" + sc.id + "' default_target '" + prev +
                                  "' missing; fell back to " + sc.default_target;
                warnings.push_back(msg);
                diagnostics.push_back({"default_target_fallback", sc.id, std::move(msg)});
            }
        }
    }
}
