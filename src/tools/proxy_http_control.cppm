// Private snapshot builder bridging ProxyRun state to control_api::HttpControlServer.
export module cli.proxy_http_control;
import std;
import cli.control;
import cli.dns_message_runtime;
import cli.openvpn_server;
import cli.proxy_control;
import cli.proxy_control_operations;
import cli.proxy_group_health;
import cli.proxy_listener;
import cli.proxy_mode;
import cli.proxy_run_state;
import cli.tailscale_outbound;
import config;
import control_api;
import control_api.types;
import platform.network_state;
import relay;
import rules;

export namespace cli::run_detail {
    inline auto ordered_action_name(config::OrderedTcpAction action) noexcept -> std::string_view {
        switch (action) {
        case config::OrderedTcpAction::sniff: return "sniff";
        case config::OrderedTcpAction::resolve: return "resolve";
        case config::OrderedTcpAction::route: return "route";
        case config::OrderedTcpAction::reject: return "reject";
        case config::OrderedTcpAction::route_options: return "route-options";
        case config::OrderedTcpAction::hijack_dns: return "hijack-dns";
        case config::OrderedTcpAction::bypass: return "bypass";
        }
        return "route";
    }

    inline auto summarize_rule_predicate(rules::Rule const& rule) -> std::string {
        if (rule.children.empty())
            return rule.value.empty() ? rule.type : std::format("{}={}", rule.type, rule.value);
        std::string out = rule.type + "(";
        for (std::size_t i = 0; i < rule.children.size() && i < 4; ++i) {
            if (i) out += ", ";
            out += summarize_rule_predicate(rule.children[i]);
        }
        if (rule.children.size() > 4) out += std::format(", +{} more", rule.children.size() - 4);
        out.push_back(')');
        return out;
    }

    inline auto build_rules_snapshot(config::Config const& cfg) -> std::vector<control_api::RuleMetric> {
        std::vector<control_api::RuleMetric> out;
        auto default_target = cfg.default_outbound_name.empty()
            ? (cfg.default_outbound == 1 ? std::string("block") : cfg.direct_outbound_name)
            : cfg.default_outbound_name;
        if (cfg.ordered_tcp) {
            out.reserve(cfg.ordered_tcp->rules.size() + 1);
            for (std::size_t i = 0; i < cfg.ordered_tcp->rules.size(); ++i) {
                auto const& r = cfg.ordered_tcp->rules[i];
                control_api::RuleMetric rm{};
                rm.index = i + 1;
                rm.action = std::string(ordered_action_name(r.action));
                if (r.outbound_name) rm.target = *r.outbound_name;
                else if (r.action == config::OrderedTcpAction::bypass) rm.target = cfg.direct_outbound_name;
                else if (r.action == config::OrderedTcpAction::reject) rm.target = "reject";
                else if (r.action == config::OrderedTcpAction::hijack_dns) rm.target = "dns";
                if (r.set_tag) {
                    rm.type = "rule-set";
                    rm.summary = "rule-set=" + *r.set_tag;
                } else if (!r.predicates.rules.empty()) {
                    rm.type = r.predicates.rules.front().type;
                    rm.summary = summarize_rule_predicate(r.predicates.rules.front());
                } else {
                    rm.type = "match-all";
                    rm.summary = "any";
                }
                if (r.domain != config::OrderedTcpDomain::explicit_target) {
                    auto const* src = r.domain == config::OrderedTcpDomain::fakeip ? "fakeip"
                        : (r.domain == config::OrderedTcpDomain::reverse_dns ? "reverse" : "sniffed");
                    rm.summary += std::format(" domain-source={}", src);
                }
                if (rm.summary.size() > 192) { rm.summary.resize(189); rm.summary += "..."; }
                rm.target_display_name = std::string(cfg.outbound_display_name(rm.target));
                out.push_back(std::move(rm));
            }
            auto final_label = std::string(cfg.outbound_display_name(default_target));
            out.push_back({cfg.ordered_tcp->rules.size() + 1, "final",
                cfg.default_outbound == 1 ? "reject" : "route", default_target, "default-outbound", std::move(final_label)});
            return out;
        }
        auto final_label = std::string(cfg.outbound_display_name(default_target));
        out.push_back({1, "final",
            cfg.default_outbound == 1 ? "reject" : "route", std::move(default_target), "default-outbound", std::move(final_label)});
        return out;
    }

    struct ResolvedOutboundMeta {
        std::string type;
        std::string kind = "outbound";
        std::optional<int> version;
        std::optional<bool> system;
        std::string interface_name;
    };

    inline auto resolve_outbound_member_meta(config::Config const& cfg, std::string_view name) -> ResolvedOutboundMeta {
        if (name == "direct" || (!cfg.direct_outbound_name.empty() && name == cfg.direct_outbound_name))
            return {.type = "direct", .kind = "outbound"};
        if (name == "block") return {.type = "block", .kind = "outbound"};
        auto has_named = [&](auto const& vec) {
            return std::ranges::any_of(vec, [&](auto const& n) { return n.name == name; });
        };
        if (has_named(cfg.vless_outbounds)) return {.type = "vless"};
        if (has_named(cfg.shadowsocks_outbounds)) return {.type = "shadowsocks"};
        if (has_named(cfg.trojan_outbounds)) return {.type = "trojan"};
        if (has_named(cfg.anytls_outbounds)) return {.type = "anytls"};
        if (has_named(cfg.hysteria2_outbounds)) return {.type = "hysteria2"};
        for (auto const& n : cfg.snell_outbounds) {
            if (n.name == name) return {.type = "snell", .kind = "outbound", .version = static_cast<int>(n.config.version)};
        }
        if (has_named(cfg.shadowtls_outbounds)) return {.type = "shadowtls"};
        if (has_named(cfg.tuic_outbounds)) return {.type = "tuic"};
        if (has_named(cfg.masque_outbounds)) return {.type = "masque"};
        if (has_named(cfg.ssh_outbounds)) return {.type = "ssh"};
        if (has_named(cfg.naive_outbounds)) return {.type = "naive"};
        for (auto const& n : cfg.tcp_proxy_outbounds) {
            if (n.name == name) {
                auto proto = n.config.protocol == config::TcpProxyProtocol::http_connect ? "http" : "socks5";
                return {.type = proto};
            }
        }
        for (auto const& ep : cfg.endpoints) {
            if (ep.name == name) {
                return {.type = std::string(config::endpoint_kind_name(ep.kind)), .kind = "endpoint",
                        .system = ep.is_system(), .interface_name = ep.l3().interface_name};
            }
        }
        for (auto const& g : cfg.selectors) {
            if (g.name == name) return {.type = std::string(control_group_mode(g.mode)), .kind = "outbound"};
        }
        if (cfg.services.tor && name == "tor") return {.type = "tor"};
        return {};
    }

    struct EndpointRuntimeHealth {
        std::vector<bool> masque_server_healthy;
        std::vector<std::uint16_t> masque_server_ports;
        std::vector<bool> masque_tun_healthy;
        bool masque_runtime_healthy = true;
        bool tun_runtime_healthy = true;
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr;
    };

    template<class Masque, class Tun>
    inline auto capture_endpoint_runtime_health(Masque const& masque, Tun const& tun,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr) -> EndpointRuntimeHealth {
        EndpointRuntimeHealth h{.masque_runtime_healthy = masque.healthy(), .tun_runtime_healthy = tun.healthy(), .openvpn_servers = openvpn_servers};
        for (std::size_t i = 0, n = masque.endpoint_count(); i < n; ++i) {
            h.masque_server_healthy.push_back(masque.endpoint_healthy(i));
            h.masque_server_ports.push_back(masque.endpoint_bound_port(i));
        }
        for (std::size_t i = 0, n = tun.endpoint_count(); i < n; ++i) h.masque_tun_healthy.push_back(tun.endpoint_healthy(i));
        return h;
    }

    inline auto build_endpoints_snapshot(
        config::Config const& cfg,
        EndpointRuntimeHealth const& rt_health) -> std::vector<control_api::EndpointStatusMetric> {
        std::vector<control_api::EndpointStatusMetric> out;
        out.reserve(cfg.endpoints.size());
        std::size_t ovpn_srv_idx = 0, masque_srv_idx = 0, masque_tun_idx = 0;
        for (auto const& ep : cfg.endpoints) {
            control_api::EndpointStatusMetric item{};
            item.name = ep.name; item.display_name = std::string(cfg.outbound_display_name(ep.name));
            item.type = std::string(config::endpoint_kind_name(ep.kind));
            item.role = (ep.kind == config::EndpointKind::openvpn_server || ep.kind == config::EndpointKind::masque_server) ? "server" : "client";
            item.system = ep.is_system(); item.interface_name = ep.l3().interface_name; item.state = "running";
            switch (ep.kind) {
            case config::EndpointKind::wireguard: {
                auto const& w = std::get<config::WireGuardEndpoint>(ep.config);
                item.addresses = w.addresses;
                item.peers = static_cast<std::uint32_t>(w.peers.empty() ? (w.peer_public_key_file.empty() ? 0u : 1u) : w.peers.size());
                break;
            }
            case config::EndpointKind::tailscale: {
                auto const& t = std::get<config::TailscaleEndpoint>(ep.config);
                auto ts = cli::tailscale_outbound::endpoint_status(ep.name);
                item.state = !ts.registered ? "stopped" : (ts.control_connected ? "running" : "disconnected");
                auto base = t.hostname.empty() ? t.control_url : t.hostname;
                item.detail = ts.home_derp ? std::format("{} derp={}", base, ts.home_derp) : std::move(base);
                break;
            }
            case config::EndpointKind::openvpn_client: {
                auto const& c = std::get<config::OpenVpnClientEndpoint>(ep.config);
                if (!c.host.empty()) item.detail = std::format("{}:{}", c.host, c.port);
                break;
            }
            case config::EndpointKind::openvpn_server: {
                auto const& s = std::get<config::OpenVpnServerEndpoint>(ep.config);
                item.addresses = s.addresses;
                if (rt_health.openvpn_servers) {
                    bool const ok = ovpn_srv_idx < rt_health.openvpn_servers->endpoint_count()
                        ? rt_health.openvpn_servers->endpoint_healthy(ovpn_srv_idx)
                        : rt_health.openvpn_servers->healthy();
                    if (!ok) item.state = "degraded";
                    if (ovpn_srv_idx < rt_health.openvpn_servers->endpoint_count()) {
                        auto st = rt_health.openvpn_servers->stats(ovpn_srv_idx);
                        item.peers = static_cast<std::uint32_t>(st.active_clients);
                        auto port = rt_health.openvpn_servers->bound_port(ovpn_srv_idx);
                        item.detail = std::format("port={}", port ? port : s.listen_port);
                    } else item.detail = std::format("port={}", s.listen_port);
                } else item.detail = std::format("port={}", s.listen_port);
                ++ovpn_srv_idx;
                break;
            }
            case config::EndpointKind::openconnect: {
                auto const& c = std::get<config::OpenConnectEndpoint>(ep.config);
                if (!c.host.empty()) item.detail = std::format("{}:{}", c.host, c.port);
                break;
            }
            case config::EndpointKind::masque_client: {
                auto const& m = std::get<config::MasqueClientEndpoint>(ep.config);
                item.addresses = m.local_addresses;
                if (item.system) {
                    bool const ok = masque_tun_idx < rt_health.masque_tun_healthy.size()
                        ? rt_health.masque_tun_healthy[masque_tun_idx]
                        : rt_health.tun_runtime_healthy;
                    if (!ok) item.state = "degraded";
                    ++masque_tun_idx;
                }
                if (!m.host.empty()) item.detail = std::format("{}:{}", m.host, m.port);
                break;
            }
            case config::EndpointKind::masque_server: {
                auto const& s = std::get<config::MasqueServerEndpoint>(ep.config);
                item.addresses = s.addresses;
                bool const ok = masque_srv_idx < rt_health.masque_server_healthy.size()
                    ? rt_health.masque_server_healthy[masque_srv_idx]
                    : rt_health.masque_runtime_healthy;
                if (!ok) item.state = "degraded";
                auto port = (masque_srv_idx < rt_health.masque_server_ports.size() && rt_health.masque_server_ports[masque_srv_idx])
                    ? rt_health.masque_server_ports[masque_srv_idx] : s.listen_port;
                item.detail = std::format("port={}", port);
                ++masque_srv_idx;
                break;
            }
            }
            out.push_back(std::move(item));
        }
        return out;
    }

    inline auto build_endpoints_snapshot(
        config::Config const& cfg, bool masque_ok = true, bool tun_ok = true,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr) -> std::vector<control_api::EndpointStatusMetric> {
        return build_endpoints_snapshot(cfg, EndpointRuntimeHealth{
            .masque_runtime_healthy = masque_ok, .tun_runtime_healthy = tun_ok, .openvpn_servers = openvpn_servers});
    }

    template<class Listeners, class Udp, class Hy2, class Masque, class Tuic, class Tun>
    auto build_runtime_components(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        DnsMessageRuntime const& dns_messages,
        Udp const& udp,
        Hy2 const& hy2,
        Masque const& masque,
        Tuic const& tuic,
        Tun const& tun,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr) -> control_api::RuntimeComponents {
        control_api::RuntimeComponents comp{};
        std::size_t tun_count = 0;
        bool ordinary_ok = true;
        for (auto const& l : listeners) {
            if (l.tun) { ++tun_count; continue; }
            if (!l.hy2 && !l.masque && !l.tuic && l.server && !l.server->healthy()) ordinary_ok = false;
        }
        bool listeners_ok = ordinary_ok && hy2.healthy() && masque.healthy() && tuic.healthy() && udp.healthy();
        comp.listeners.count = listeners.size();
        comp.listeners.healthy = listeners_ok;
        comp.listeners.state = listeners.empty() ? "disabled" : (listeners_ok ? "running" : "degraded");
        if (!listeners_ok) {
            comp.listeners.detail = !hy2.healthy() ? "hy2-failed" :
                !masque.healthy() ? "masque-failed" : !tuic.healthy() ? "tuic-failed" :
                !udp.healthy() ? "udp-failed" : "listener-failed";
        }
        bool has_dns = running && running->dns.has_value();
        bool has_dns_listener = dns_messages.has_listeners();
        bool dns_ok = !has_dns_listener || dns_messages.healthy();
        comp.dns.count = has_dns ? running->dns->servers.size() : (has_dns_listener ? 1u : 0u);
        comp.dns.healthy = dns_ok;
        comp.dns.state = (!has_dns && !has_dns_listener) ? "disabled" : (dns_ok ? "running" : "degraded");
        if (has_dns_listener) comp.dns.detail = dns_ok ? "listener" : "dns-listener-failed";
        else if (has_dns) comp.dns.detail = "resolver";

        bool tun_ok = tun_count == 0 || tun.healthy();
        comp.tun.count = tun_count;
        comp.tun.healthy = tun_ok;
        comp.tun.state = tun_count == 0 ? "disabled" : (tun_ok ? "running" : "degraded");
        if (tun_count > 0 && !tun_ok) comp.tun.detail = "tun-failed";

        auto ep_health = capture_endpoint_runtime_health(masque, tun, openvpn_servers);
        auto ep_rows = running ? build_endpoints_snapshot(*running, ep_health) : std::vector<control_api::EndpointStatusMetric>{};
        std::size_t const ep_count = ep_rows.size();
        auto bad_ep = std::ranges::find_if(ep_rows, [](auto const& r) { return r.state != "running"; });
        bool const ep_ok = (bad_ep == ep_rows.end());
        comp.endpoints.count = ep_count;
        comp.endpoints.healthy = ep_ok;
        comp.endpoints.state = ep_count == 0 ? "disabled" : (ep_ok ? "running" : "degraded");
        if (!ep_ok) {
            if (bad_ep->type == "openvpn-server") comp.endpoints.detail = "openvpn-server-failed";
            else if (bad_ep->type == "masque-server") comp.endpoints.detail = "masque-server-failed";
            else if (bad_ep->type == "masque-client") comp.endpoints.detail = "masque-tun-failed";
            else comp.endpoints.detail = bad_ep->type + "-" + bad_ep->state;
        }
        return comp;
    }

    template<class Listeners, class Udp, class Hy2, class Masque, class Tuic, class Tun>
    auto sync_runtime_health(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        DnsMessageRuntime const& dns_messages,
        Udp const& udp,
        Hy2 const& hy2,
        Masque const& masque,
        Tuic const& tuic,
        Tun const& tun,
        ControlOperations const& operations,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr) -> control_api::RuntimeComponents {
        auto comp = build_runtime_components(listeners, running, dns_messages, udp, hy2, masque, tuic, tun, openvpn_servers);
        auto rs = operations.reload_status();
        publish_runtime_health({
            .active = true,
            .listeners_state = comp.listeners.state,
            .listeners_healthy = comp.listeners.healthy,
            .listeners_count = comp.listeners.count,
            .dns_state = comp.dns.state,
            .dns_healthy = comp.dns.healthy,
            .tun_state = comp.tun.state,
            .tun_healthy = comp.tun.healthy,
            .endpoints_state = comp.endpoints.state,
            .endpoints_healthy = comp.endpoints.healthy,
            .endpoints_count = comp.endpoints.count,
            .restart_required = rs.restart_required,
            .restart_reasons = std::move(rs.restart_reasons),
        });
        return comp;
    }

    template<class Listeners>
    auto build_control_api_snapshot(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        unsigned workers,
        std::span<std::string const> outbound_names,
        platform::network::Snapshot const* network,
        OutboundGroupHealth const* health,
        ControlOperations const& operations,
        LocalControl const& control,
        RuntimeRouteModeController const* route_mode = nullptr,
        control_api::SnapshotFields fields = control_api::SnapshotFields::all,
        std::optional<std::uint64_t> target_connection_id = std::nullopt,
        std::span<std::unique_ptr<RetiredTcpGeneration> const> retired_tcp = {},
        std::pair<std::uint64_t, std::uint64_t> reclaimed_bytes = {0, 0},
        std::optional<control_api::RuntimeComponents> const& components = std::nullopt,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr,
        EndpointRuntimeHealth const* endpoint_health = nullptr) -> control_api::ControlSnapshot {
        control_api::ControlSnapshot snap{};
        bool need_meta = control_api::has_field(fields, control_api::SnapshotFields::meta);
        bool need_listeners = control_api::has_field(fields, control_api::SnapshotFields::listeners);
        bool need_connections = control_api::has_field(fields, control_api::SnapshotFields::connections);
        bool need_groups = control_api::has_field(fields, control_api::SnapshotFields::groups);
        bool need_rules = control_api::has_field(fields, control_api::SnapshotFields::rules);
        bool need_endpoints = control_api::has_field(fields, control_api::SnapshotFields::endpoints);
        if (need_meta) {
            if (route_mode) {
                snap.route_mode = std::string(route_mode->mode_name());
                snap.global_outbound = route_mode->global_outbound_name;
            } else if (running) {
                snap.global_outbound = running->default_outbound_name;
            }
            if (running && !snap.global_outbound.empty())
                snap.global_outbound_display_name = std::string(running->outbound_display_name(snap.global_outbound));
            snap.instance = std::string(operations.resolve_instance(control.instance()));
            snap.workers = workers;
            snap.control_generation = operations.generation();
            auto rs = operations.reload_status();
            snap.reload = {rs.last_operation_id, std::move(rs.last_state), rs.restart_required, std::move(rs.restart_reasons)};
            if (components) {
                snap.components = *components;
            } else {
                snap.components.listeners = {listeners.empty() ? "disabled" : "running", true, listeners.size(), {}};
                if (running && running->dns)
                    snap.components.dns = {"running", true, running->dns->servers.size(), running->dns->listen ? "listener" : "resolver"};
                std::size_t tun_n = running ? static_cast<std::size_t>(std::ranges::count_if(running->inbounds,
                    [](auto const& in) { return in.tun.has_value(); })) : 0u;
                if (tun_n > 0) snap.components.tun = {"running", true, tun_n, {}};
                if (running && !running->endpoints.empty())
                    snap.components.endpoints = {"running", true, running->endpoints.size(), {}};
            }
        }
        auto diag = control.diagnostics();
        snap.authorized_requests = diag.authorized;
        snap.unauthorized_requests = diag.unauthorized;
        snap.expired_requests = diag.expired;
        snap.reply_failed = diag.reply_failed;

        if (need_listeners || need_connections) {
            auto now = std::chrono::steady_clock::now();
            if (need_listeners) snap.listeners.reserve(listeners.size());
            auto collect_rows = [&](std::size_t index, std::span<relay::ActiveConnection const> active_rows) -> bool {
                if (!need_connections) return false;
                for (auto const& row : active_rows) {
                    if (target_connection_id) {
                        if (row.id != *target_connection_id) continue;
                    } else if (snap.connections.size() >= 1024) break;
                    control_api::ConnectionMetric cm{};
                    cm.id = row.id;
                    cm.listener = index;
                    cm.protocol = std::string(relay::traffic_protocol_name(row.protocol));
                    cm.path = std::string(control_path(row.path));
                    cm.destination_port = row.destination_port;
                    cm.upload_bytes = row.bytes.upload;
                    cm.download_bytes = row.bytes.download;
                    cm.inbound = row.inbound_name;
                    if (row.source) cm.source = control_endpoint(*row.source);
                    cm.process_path = row.process_path;
                    cm.source_uid = row.source_uid;
                    cm.can_close = row.can_close;
                    if (now >= row.started)
                        cm.duration_ms = static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::milliseconds>(now - row.started).count());
                    if (row.route) {
                        cm.target = control_endpoint(row.route->target);
                        cm.route_mode = row.route->mode == relay::TrafficRouteMode::ordered ? "ordered" : "indexed";
                        cm.route_rule = row.route->rule ? std::to_string(*row.route->rule + 1) : "default";
                        if (row.route->outbound < outbound_names.size()) {
                            cm.outbound = outbound_names[row.route->outbound];
                            if (running) cm.outbound_display_name = std::string(running->outbound_display_name(cm.outbound));
                        }
                    }
                    snap.connections.push_back(std::move(cm));
                    if (target_connection_id) return true;
                }
                return false;
            };
            for (std::size_t index = 0; index < listeners.size(); ++index) {
                auto const& listener = listeners[index];
                auto traffic = listener.server->traffic_snapshot();
                if (need_listeners)
                    snap.listeners.push_back({index, listener.port, traffic.active.size(),
                        traffic.bytes.upload, traffic.bytes.download});
                if (collect_rows(index, traffic.active)) return snap;
            }
            for (auto const& gen : retired_tcp) {
                if (!gen) continue;
                for (std::size_t index = 0; index < gen->listeners.size(); ++index) {
                    auto traffic = gen->listeners[index].server->traffic_snapshot();
                    if (need_listeners && !snap.listeners.empty()) {
                        auto& slot = snap.listeners[std::min(index, snap.listeners.size() - 1)];
                        slot.active_sessions += traffic.active.size();
                        slot.upload_bytes += traffic.bytes.upload;
                        slot.download_bytes += traffic.bytes.download;
                    }
                    if (collect_rows(index, traffic.active)) return snap;
                }
            }
            if (need_listeners && !snap.listeners.empty()) {
                snap.listeners.front().upload_bytes += reclaimed_bytes.first;
                snap.listeners.front().download_bytes += reclaimed_bytes.second;
            }
        }
        if (need_groups && running) {
            auto generation = network ? std::optional(network->generation) : std::nullopt;
            for (std::size_t idx = 0; idx < running->selectors.size(); ++idx) {
                auto const& group = running->selectors[idx];
                control_api::GroupMetric gm{group.name, std::string(control_group_mode(group.mode)),
                    group.selected, health && health->override_member(idx).has_value(), {},
                    std::string(running->outbound_display_name(group.name)),
                    std::string(running->outbound_display_name(group.selected))};
                for (std::size_t m = 0; m < group.members.size(); ++m) {
                    auto obs = health ? health->observe(*running, idx, m, generation) :
                        OutboundGroupHealth::Observation{.state = "not-probed"};
                    auto meta = resolve_outbound_member_meta(*running, group.members[m]);
                    gm.members.push_back({group.members[m], std::string(obs.state), obs.latency_ms,
                        obs.ewma_ms, obs.last_status, obs.breaker_open,
                        std::string(running->outbound_display_name(group.members[m])),
                        meta.type, meta.type, std::move(meta.kind), meta.version, meta.system, std::move(meta.interface_name)});
                }
                snap.groups.push_back(std::move(gm));
            }
        }
        if (need_endpoints && running) {
            snap.endpoints = endpoint_health ? build_endpoints_snapshot(*running, *endpoint_health)
                : build_endpoints_snapshot(*running, !components || components->endpoints.detail != "masque-server-failed",
                    !components || components->endpoints.detail != "masque-tun-failed", openvpn_servers);
        }
        if (need_rules && running) snap.rules = build_rules_snapshot(*running);
        return snap;
    }
}
