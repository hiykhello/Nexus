// Process-local operation state, hot-reload restart classification & bounded control event history.
export module cli.proxy_control_operations;
import std;
import config;
import platform.socket_options;

export namespace cli::run_detail {
    inline auto control_number(std::string_view text) noexcept -> std::optional<std::uint64_t> {
        std::uint64_t value;
        auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (error != std::errc{} || end != text.data() + text.size()) return {};
        return value;
    }

    struct ReloadOutcome {
        bool ok = false;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
        std::string error;
    };

    struct ReloadStatus {
        std::uint64_t last_operation_id = 0;
        std::string last_state;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
    };

    inline auto join_restart_reasons(std::span<std::string const> reasons) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < reasons.size(); ++i) {
            if (i) out.push_back(',');
            out += reasons[i];
        }
        return out;
    }

    inline auto error_implies_restart(std::string_view err) noexcept -> bool {
        return err.contains("requires restart") || err.contains("require restart") ||
            err == "configured inbound has an independent packet routing context" ||
            err == "no traffic rule files configured";
    }

    inline auto masque_endpoints_reload_compatible(config::Config const& running, config::Config const& candidate) noexcept -> bool {
        auto same_l3 = [](config::EndpointL3Options const& a, config::EndpointL3Options const& b) noexcept {
            return a.system == b.system && a.interface_name == b.interface_name && a.mtu == b.mtu &&
                a.udp_mapping == b.udp_mapping && a.udp_filtering == b.udp_filtering &&
                a.udp_nat_max == b.udp_nat_max && a.udp_timeout_ms == b.udp_timeout_ms &&
                a.on_demand == b.on_demand && a.idle_timeout_s == b.idle_timeout_s;
        };
        auto same_tcp_opts = [](auto const& a, auto const& b) noexcept -> bool { return a == b; };
        auto is_masque_ep = [](config::NamedEndpoint const& ep) noexcept {
            return ep.kind == config::EndpointKind::masque_server || (ep.kind == config::EndpointKind::masque_client && ep.is_system());
        };
        std::vector<config::NamedEndpoint const*> r_ep, c_ep;
        for (auto const& ep : running.endpoints) if (is_masque_ep(ep)) r_ep.push_back(&ep);
        for (auto const& ep : candidate.endpoints) if (is_masque_ep(ep)) c_ep.push_back(&ep);
        if (r_ep.size() != c_ep.size()) return false;
        if (r_ep.empty()) return true;
        bool has_sys_client = false;
        for (std::size_t i = 0; i < r_ep.size(); ++i) {
            if (r_ep[i]->name != c_ep[i]->name || r_ep[i]->kind != c_ep[i]->kind) return false;
            if (r_ep[i]->kind == config::EndpointKind::masque_server) {
                auto const& a = std::get<config::MasqueServerEndpoint>(r_ep[i]->config);
                auto const& b = std::get<config::MasqueServerEndpoint>(c_ep[i]->config);
                if (!same_l3(a.l3, b.l3) || a.listen_host != b.listen_host || a.listen_address != b.listen_address ||
                    a.listen_ipv6 != b.listen_ipv6 || a.listen_port != b.listen_port || a.certificate_file != b.certificate_file ||
                    a.private_key_file != b.private_key_file || a.certificate_provider != b.certificate_provider ||
                    a.ech_key_file != b.ech_key_file || a.alpn != b.alpn || a.cert_hot_reload != b.cert_hot_reload ||
                    a.versions != b.versions || a.path != b.path || a.authority != b.authority || a.bearer_file != b.bearer_file ||
                    a.basic_username != b.basic_username || a.basic_password_file != b.basic_password_file ||
                    a.addresses != b.addresses || a.client_addresses != b.client_addresses || a.advertise_routes != b.advertise_routes ||
                    a.allow_ips != b.allow_ips || a.native_bytes != b.native_bytes) return false;
            } else {
                has_sys_client = true;
                auto const& a = std::get<config::MasqueClientEndpoint>(r_ep[i]->config);
                auto const& b = std::get<config::MasqueClientEndpoint>(c_ep[i]->config);
                if (!same_l3(a.l3, b.l3) || a.host != b.host || a.port != b.port || a.authority != b.authority ||
                    a.server_name != b.server_name || a.ca_file != b.ca_file || a.certificate_sha256 != b.certificate_sha256 ||
                    a.remote_public_key_spki != b.remote_public_key_spki || a.key_exchange != b.key_exchange || a.fingerprint != b.fingerprint ||
                    a.version != b.version || a.disable_version_fallback != b.disable_version_fallback || a.path != b.path ||
                    a.protocol != b.protocol || a.headers != b.headers || a.bearer_file != b.bearer_file ||
                    a.basic_username != b.basic_username || a.basic_password_file != b.basic_password_file ||
                    a.local_v4 != b.local_v4 || a.local_v6 != b.local_v6 || a.local_addresses != b.local_addresses ||
                    a.advertise_routes != b.advertise_routes || a.handshake_timeout_ms != b.handshake_timeout_ms ||
                    a.idle_timeout_ms != b.idle_timeout_ms || a.connect_timeout_ms != b.connect_timeout_ms || a.native_bytes != b.native_bytes ||
                    a.bootstrap_resolver != b.bootstrap_resolver || a.bootstrap_index != b.bootstrap_index || a.detour != b.detour ||
                    a.detour_index != b.detour_index || !same_tcp_opts(a.tcp_options, b.tcp_options) || a.alpn != b.alpn ||
                    a.ech.dns != b.ech.dns || a.ech.config_file != b.ech.config_file || a.ech.query_server_name != b.ech.query_server_name) return false;
            }
        }
        if (!has_sys_client) return true;
        if (running.direct_connect_timeout_ms != candidate.direct_connect_timeout_ms || !same_tcp_opts(running.direct_tcp_options, candidate.direct_tcp_options)) return false;
        auto same_hop = [&](std::size_t idx, std::optional<std::size_t>& next_detour) noexcept -> bool {
            std::size_t rb = 2, cb = 2;
            auto chk = [&](auto const& rl, auto const& cl, auto cmp, auto get_det) noexcept -> int {
                bool ir = idx >= rb && idx < rb + rl.size(), ic = idx >= cb && idx < cb + cl.size();
                if (!ir && !ic) { rb += rl.size(); cb += cl.size(); return 0; }
                if (!ir || !ic) return -1;
                auto const& a = rl[idx - rb]; auto const& b = cl[idx - cb];
                if (a.name != b.name || !cmp(a.config, b.config)) return -1;
                next_detour = get_det(a.config); return 1;
            };
            auto cbase = [&](auto const& a, auto const& b) noexcept {
                return a.host == b.host && a.port == b.port && a.detour == b.detour && a.detour_index == b.detour_index &&
                    a.bootstrap_index == b.bootstrap_index && a.connect_timeout_ms == b.connect_timeout_ms && same_tcp_opts(a.tcp_options, b.tcp_options);
            };
            auto cconn = [&](auto const& a, auto const& b) noexcept {
                return cbase(a.connection, b.connection) && a.connection.server_name == b.connection.server_name &&
                    a.connection.ca_file == b.connection.ca_file && a.connection.password_file == b.connection.password_file;
            };
            int r = 0;
            if ((r = chk(running.vless_outbounds, candidate.vless_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.uuid_file == b.uuid_file && a.server_name == b.server_name && a.ca_file == b.ca_file && a.vision == b.vision; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.shadowsocks_outbounds, candidate.shadowsocks_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.method == b.method && a.key_file == b.key_file && a.identity_key_files == b.identity_key_files && a.udp_over_tcp == b.udp_over_tcp && a.udp_native == b.udp_native; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.trojan_outbounds, candidate.trojan_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.password_file == b.password_file && a.server_name == b.server_name && a.ca_file == b.ca_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.anytls_outbounds, candidate.anytls_outbounds, cconn, [](auto const& x) { return x.connection.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.hysteria2_outbounds, candidate.hysteria2_outbounds, cconn, [](auto const& x) { return x.connection.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.snell_outbounds, candidate.snell_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.psk_file == b.psk_file && a.version == b.version && a.user_file == b.user_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.shadowtls_outbounds, candidate.shadowtls_outbounds, cconn, [](auto const& x) { return x.connection.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.tuic_outbounds, candidate.tuic_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.uuid_file == b.uuid_file && a.password_file == b.password_file && a.server_name == b.server_name && a.ca_file == b.ca_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.masque_outbounds, candidate.masque_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.authority == b.authority && a.bearer_file == b.bearer_file && a.server_name == b.server_name && a.ca_file == b.ca_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.ssh_outbounds, candidate.ssh_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.user == b.user && a.password_file == b.password_file && a.private_key_file == b.private_key_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.naive_outbounds, candidate.naive_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.username == b.username && a.password_file == b.password_file && a.server_name == b.server_name && a.ca_file == b.ca_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            if ((r = chk(running.tcp_proxy_outbounds, candidate.tcp_proxy_outbounds, [&](auto const& a, auto const& b) noexcept { return cbase(a, b) && a.protocol == b.protocol && a.username == b.username && a.password_file == b.password_file; }, [](auto const& x) { return x.detour_index; })) != 0) return r > 0;
            auto find_ep = [&](config::Config const& cfg, std::size_t base) -> config::NamedEndpoint const* {
                for (auto const& ep : cfg.endpoints) { if (!ep.is_routable()) continue; if (base == idx) return &ep; ++base; }
                return nullptr;
            };
            auto const *re = find_ep(running, rb), *ce = find_ep(candidate, cb);
            if (!re || !ce || re->name != ce->name || re->kind != ce->kind || re->detour_index() != ce->detour_index()) return false;
            next_detour = re->detour_index();
            if (re->kind == config::EndpointKind::openvpn_client) {
                auto const &a = std::get<config::OpenVpnClientEndpoint>(re->config), &b = std::get<config::OpenVpnClientEndpoint>(ce->config);
                return same_l3(a.l3, b.l3) && a.host == b.host && a.port == b.port && a.transport == b.transport && a.server_name == b.server_name && a.ca_file == b.ca_file && a.username == b.username && a.password_file == b.password_file && a.static_key_file == b.static_key_file && a.client_cert_file == b.client_cert_file && a.client_key_file == b.client_key_file;
            }
            if (re->kind == config::EndpointKind::openconnect) {
                auto const &a = std::get<config::OpenConnectEndpoint>(re->config), &b = std::get<config::OpenConnectEndpoint>(ce->config);
                return same_l3(a.l3, b.l3) && a.host == b.host && a.port == b.port && a.server_name == b.server_name && a.ca_file == b.ca_file && a.username == b.username && a.password_file == b.password_file && a.cookie_file == b.cookie_file && a.client_cert_file == b.client_cert_file && a.client_key_file == b.client_key_file && a.dtls == b.dtls && a.dtls_fallback == b.dtls_fallback;
            }
            return false;
        };
        for (auto const* ep : r_ep) {
            if (ep->kind != config::EndpointKind::masque_client) continue;
            auto const& m = std::get<config::MasqueClientEndpoint>(ep->config);
            if (!m.detour_index || *m.detour_index < 2) continue;
            for (std::size_t cur = *m.detour_index, depth = 0; depth < 16; ++depth) {
                std::optional<std::size_t> next_det;
                if (!same_hop(cur, next_det)) return false;
                if (!next_det || *next_det < 2) break;
                cur = *next_det;
            }
        }
        return true;
    }

    inline auto classify_reload_restart_reasons(
        config::Config const& running,
        config::Config const& candidate,
        bool tcp_admission_reloadable,
        bool has_routed_tun,
        bool secrets_changed,
        std::string_view error_hint = {}) -> std::vector<std::string> {
        std::vector<std::string> reasons;
        auto add = [&](std::string_view reason) {
            if (!std::ranges::contains(reasons, reason)) reasons.emplace_back(reason);
        };
        if (error_hint.contains("log sinks")) add("log");
        if (error_hint.contains("TUN strict-route DNS hijack")) add("tun-strict-route-dns-hijack");
        if (error_hint.contains("TUN kernel route address sets")) add("tun-route-sets");
        if (error_hint.contains("DNS reverse-mapping")) add("dns-reverse-mapping");
        if (error_hint.contains("DNS listen endpoint")) add("dns-listen");
        if (error_hint.contains("response-phase DNS rules")) add("dns-response-rules");
        if (error_hint.contains("outbound bootstrap resolver")) add("outbound-bootstrap");
        if (error_hint.contains("outbound credentials")) add("outbound-credentials");
        if (error_hint.contains("listener change requires restart")) add("listeners");

        auto same_state = [](std::optional<config::StateOptions> const& a, std::optional<config::StateOptions> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->directory == b->directory && a->cache_directory == b->cache_directory &&
                a->dns_cache_max_bytes == b->dns_cache_max_bytes &&
                a->ruleset_cache_max_bytes == b->ruleset_cache_max_bytes &&
                a->fakeip_per_mapping == b->fakeip_per_mapping;
        };
        auto same_ntp = [](std::optional<config::NtpConfig> const& a, std::optional<config::NtpConfig> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->host == b->host && a->port == b->port &&
                a->interval_ms == b->interval_ms && a->timeout_ms == b->timeout_ms;
        };
        auto same_tun = [](std::optional<config::TunInbound> const& a, std::optional<config::TunInbound> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->interface_name == b->interface_name && a->inet4_address == b->inet4_address &&
                a->inet6_address == b->inet6_address && a->mtu == b->mtu &&
                a->auto_route == b->auto_route && a->strict_route == b->strict_route &&
                a->auto_redirect == b->auto_redirect && a->host_dns_resolved == b->host_dns_resolved &&
                a->host_dns_server == b->host_dns_server && a->tcp_flows == b->tcp_flows &&
                a->tcp_buffer == b->tcp_buffer && a->udp_idle_ms == b->udp_idle_ms &&
                a->socket_mark == b->socket_mark && a->udp_mapping == b->udp_mapping &&
                a->udp_filtering == b->udp_filtering && a->dns_hijack_tcp == b->dns_hijack_tcp &&
                a->multi_queue == b->multi_queue && a->extra.bridge_mode == b->extra.bridge_mode &&
                a->extra.device_fd_skip_ioctl == b->extra.device_fd_skip_ioctl;
        };
        auto same_dns_listen = [](std::optional<config::DnsListen> const& a, std::optional<config::DnsListen> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->address == b->address && a->ipv6 == b->ipv6 && a->port == b->port;
        };
        auto same_fakeip = [](std::optional<config::DnsFakeIp> const& a, std::optional<config::DnsFakeIp> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->first == b->first && a->last == b->last && a->ttl_seconds == b->ttl_seconds &&
                a->state_directory == b->state_directory && a->upstream == b->upstream &&
                a->per_mapping == b->per_mapping && a->ipv6 == b->ipv6;
        };
        auto same_inbound_core = [&](config::InboundConfig const& a, config::InboundConfig const& b) noexcept {
            return a.name == b.name && a.type == b.type && a.port == b.port && a.listen_ipv6 == b.listen_ipv6 &&
                a.listen_host == b.listen_host && a.listen_address == b.listen_address &&
                a.unix_path == b.unix_path && a.transparent_udp == b.transparent_udp &&
                a.listen == b.listen && same_tun(a.tun, b.tun);
        };

        if (running.workers != candidate.workers) add("workers");
        if (running.control_socket != candidate.control_socket || running.control_read_uid != candidate.control_read_uid ||
            running.control_http != candidate.control_http || running.selector_state_directory != candidate.selector_state_directory)
            add("control");
        if (!same_state(running.state, candidate.state)) add("state");
        if (!same_ntp(running.ntp, candidate.ntp)) add("ntp");
        if (running.services != candidate.services) add("services");
        if (!masque_endpoints_reload_compatible(running, candidate)) add("masque-endpoints");
        if (running.direct_network != candidate.direct_network) add("direct-network");
        if (running.shutdown_grace_ms != candidate.shutdown_grace_ms ||
            running.sessions_per_listener != candidate.sessions_per_listener ||
            running.tcp_splice_pipes != candidate.tcp_splice_pipes)
            add("process-options");

        bool had_tun = std::ranges::any_of(running.inbounds, [](auto const& in) { return in.tun.has_value(); });
        bool want_tun = std::ranges::any_of(candidate.inbounds, [](auto const& in) { return in.tun.has_value(); });
        bool tun_changed = (had_tun != want_tun);
        if (!tun_changed && had_tun) {
            std::vector<config::InboundConfig const*> rtuns, ctuns;
            for (auto const& in : running.inbounds) if (in.tun) rtuns.push_back(&in);
            for (auto const& in : candidate.inbounds) if (in.tun) ctuns.push_back(&in);
            if (rtuns.size() != ctuns.size()) tun_changed = true;
            else for (std::size_t i = 0; i < rtuns.size(); ++i)
                if (rtuns[i]->name != ctuns[i]->name || !same_tun(rtuns[i]->tun, ctuns[i]->tun)) { tun_changed = true; break; }
        }
        if (tun_changed) add("tun");

        bool listeners_changed = running.inbounds.size() != candidate.inbounds.size();
        if (!listeners_changed) {
            for (std::size_t i = 0; i < running.inbounds.size(); ++i)
                if (!same_inbound_core(running.inbounds[i], candidate.inbounds[i])) { listeners_changed = true; break; }
        }
        if (!tcp_admission_reloadable && listeners_changed) add("listeners");

        if (!tcp_admission_reloadable) {
            bool had_dns = running.dns.has_value(), want_dns = candidate.dns.has_value();
            if (had_dns != want_dns) {
                add("dns-root");
            } else if (had_dns) {
                if (!same_dns_listen(running.dns->listen, candidate.dns->listen)) add("dns-listen");
                if (!same_fakeip(running.dns->fakeip, candidate.dns->fakeip)) add("dns-fakeip");
                if (running.dns->reverse_mapping != candidate.dns->reverse_mapping) add("dns-reverse-mapping");
                if (!has_routed_tun && (running.dns->servers != candidate.dns->servers ||
                    running.dns->final != candidate.dns->final || running.dns->strategy != candidate.dns->strategy ||
                    running.dns->disable_cache != candidate.dns->disable_cache ||
                    running.dns->edns != candidate.dns->edns))
                    add("dns-root");
            }
            if (secrets_changed) add("outbound-credentials");
        }

        bool outbounds_changed = running.tunnel_count() != candidate.tunnel_count() ||
            running.default_outbound_name != candidate.default_outbound_name ||
            running.direct_outbound_name != candidate.direct_outbound_name ||
            running.block_outbound_name != candidate.block_outbound_name ||
            running.selectors.size() != candidate.selectors.size();
        if (!outbounds_changed) {
            for (std::size_t i = 0; i < running.selectors.size(); ++i) {
                auto const& a = running.selectors[i];
                auto const& b = candidate.selectors[i];
                if (a.name != b.name || a.mode != b.mode || a.members != b.members) { outbounds_changed = true; break; }
            }
        }
        if (!tcp_admission_reloadable && outbounds_changed && !error_hint.empty()) add("outbounds");

        if (!tcp_admission_reloadable && !has_routed_tun && !error_hint.empty()) {
            bool routing_changed = running.ordered_tcp.has_value() != candidate.ordered_tcp.has_value();
            if (!routing_changed && running.ordered_tcp) {
                routing_changed = running.ordered_tcp->udp != candidate.ordered_tcp->udp ||
                    running.ordered_tcp->skip_unknown != candidate.ordered_tcp->skip_unknown ||
                    running.ordered_tcp->sniff_timeout_ms != candidate.ordered_tcp->sniff_timeout_ms ||
                    running.ordered_tcp->rules.size() != candidate.ordered_tcp->rules.size() ||
                    running.ordered_tcp->sets.size() != candidate.ordered_tcp->sets.size();
            }
            if (routing_changed) add("routing");
        }

        if (reasons.empty() && error_implies_restart(error_hint)) add("config");
        return reasons;
    }

    class ControlOperations {
    public:
        enum class EventKind {
            reload_queued, reload_succeeded, reload_failed, selector_changed,
            close_queued, cache_cleared, network_changed, probe_triggered, mode_changed
        };

    private:
        enum class State { pending, succeeded, failed };
        struct Event {
            EventKind kind{};
            std::uint64_t generation = 0;
            std::uint64_t operation = 0;
        };
        struct Reload {
            std::uint64_t id = 0;
            std::uint64_t generation = 0;
            State state = State::pending;
            bool restart_required = false;
            std::vector<std::string> restart_reasons;
        };

        std::array<Reload, 64> reloads_{};
        std::array<Event, 128> events_{};
        std::uint64_t event_sequence_ = 0;
        std::uint64_t last_ = 0;
        std::uint64_t generation_ = 1;
        Reload* pending_ = nullptr;
        std::string fallback_instance_;
        std::string last_reload_state_;
        bool last_restart_required_ = false;
        std::vector<std::string> last_restart_reasons_;

        static auto generate_instance_id() -> std::string {
            static std::atomic<std::uint64_t> seq{0};
            std::uint64_t a = 0, b = 0;
            try {
                std::random_device rd;
                a = (std::uint64_t{rd()} << 32) | rd();
                b = (std::uint64_t{rd()} << 32) | rd();
            } catch (...) {}
            auto now = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            auto n = seq.fetch_add(1, std::memory_order_relaxed) + 1;
            a ^= now ^ (n * 0x9e3779b97f4a7c15ull);
            b ^= (now << 17) ^ (n * 0xbf58476d1ce4e5b9ull);
            return std::format("{:016x}{:016x}", a, b);
        }

        auto event_name(EventKind kind) const noexcept -> std::string_view {
            switch (kind) {
            case EventKind::reload_queued: return "reload-queued";
            case EventKind::reload_succeeded: return "reload-succeeded";
            case EventKind::reload_failed: return "reload-failed";
            case EventKind::selector_changed: return "selector-changed";
            case EventKind::close_queued: return "connection-close-queued";
            case EventKind::cache_cleared: return "cache-cleared";
            case EventKind::network_changed: return "network-changed";
            case EventKind::probe_triggered: return "probe-triggered";
            case EventKind::mode_changed: return "mode-changed";
            }
            std::unreachable();
        }

    public:
        ControlOperations() : fallback_instance_(generate_instance_id()) {}
        [[nodiscard]] auto resolve_instance(std::string_view local_instance) const noexcept -> std::string_view {
            return local_instance.empty() ? std::string_view(fallback_instance_) : local_instance;
        }
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
        [[nodiscard]] auto pending() const noexcept -> bool { return pending_ != nullptr; }
        auto published() noexcept -> void { ++generation_; }

        [[nodiscard]] auto reload_status() const -> ReloadStatus {
            return {last_, last_reload_state_, last_restart_required_, last_restart_reasons_};
        }

        auto record(EventKind kind, std::uint64_t operation = 0) noexcept -> void {
            events_[++event_sequence_ % events_.size()] = {kind, generation_, operation};
        }

        auto events(std::span<std::string_view const> args, std::string_view instance) const
            -> std::expected<std::string, std::string> {
            auto cursor = args.size() >= 2 ? control_number(args[1]) : std::optional<std::uint64_t>{0};
            if (!cursor) return std::unexpected("invalid-event-cursor");
            if (*cursor > event_sequence_ || (args.size() == 3 && args[2] != instance))
                return std::unexpected("stale-event-cursor");
            auto first = event_sequence_ > events_.size() ? event_sequence_ - events_.size() + 1 : 1;
            auto start = std::max(*cursor + 1, first);
            auto end = std::min(event_sequence_ + 1, start + 32);
            auto result = std::format("instance={} next={} latest={} gap={}\n",
                instance, end - 1, event_sequence_, start != *cursor + 1 ? 1 : 0);
            for (auto id = start; id < end; ++id) {
                auto const& event = events_[id % events_.size()];
                result += std::format("id={} event={} control-generation={}", id, event_name(event.kind), event.generation);
                if (event.operation) result += std::format(" operation={}", event.operation);
                result += '\n';
            }
            return result;
        }

        auto queue_reload(bool preflight_restart_required = false,
            std::span<std::string const> preflight_reasons = {},
            bool include_restart_fields = false) -> std::expected<std::string, std::string> {
            if (pending_) return std::unexpected("reload-busy");
            auto id = last_ + 1;
            auto& operation = reloads_[id % reloads_.size()];
            operation = {id, generation_, State::pending, preflight_restart_required,
                std::vector<std::string>(preflight_reasons.begin(), preflight_reasons.end())};
            pending_ = &operation;
            last_ = id;
            last_reload_state_ = "pending";
            if (preflight_restart_required) {
                last_restart_required_ = true;
                last_restart_reasons_ = operation.restart_reasons;
            }
            record(EventKind::reload_queued, id);
            if (!include_restart_fields) return std::format("id={} state=pending\n", id);
            if (!preflight_restart_required) return std::format("id={} state=pending restart-required=0\n", id);
            return std::format("id={} state=pending restart-required=1 restart-reasons={}\n",
                id, join_restart_reasons(operation.restart_reasons));
        }

        auto finish_reload(ReloadOutcome const& outcome) -> void {
            if (outcome.ok) {
                published();
                last_restart_required_ = false;
                last_restart_reasons_.clear();
                last_reload_state_ = "succeeded";
            } else {
                last_reload_state_ = "failed";
                if (outcome.restart_required) {
                    last_restart_required_ = true;
                    last_restart_reasons_ = outcome.restart_reasons;
                }
            }
            record(outcome.ok ? EventKind::reload_succeeded : EventKind::reload_failed, pending_ ? pending_->id : 0);
            if (!pending_) return;
            pending_->state = outcome.ok ? State::succeeded : State::failed;
            pending_->generation = generation_;
            pending_->restart_required = !outcome.ok && outcome.restart_required;
            pending_->restart_reasons = pending_->restart_required ? outcome.restart_reasons : std::vector<std::string>{};
            pending_ = nullptr;
        }

        auto finish_reload(bool success) noexcept -> void {
            try {
                finish_reload(ReloadOutcome{.ok = success});
            } catch (...) {
                if (success) published();
                record(success ? EventKind::reload_succeeded : EventKind::reload_failed, pending_ ? pending_->id : 0);
                if (pending_) {
                    pending_->state = success ? State::succeeded : State::failed;
                    pending_->generation = generation_;
                    pending_ = nullptr;
                }
            }
        }

        auto operation(std::string_view argument) const -> std::expected<std::string, std::string> {
            auto id = control_number(argument);
            if (!id || !*id) return std::unexpected("invalid-id");
            auto const& record = reloads_[*id % reloads_.size()];
            if (record.id != *id) return std::unexpected("unknown-operation");
            auto state = record.state == State::pending ? "pending" :
                record.state == State::succeeded ? "succeeded" : "failed";
            auto response = std::format("id={} action=reload state={} control-generation={}\n",
                record.id, state, record.generation);
            if (record.state == State::failed) response += "reason=reload-failed\n";
            if (record.restart_required) {
                response += "restart-required=1\n";
                if (!record.restart_reasons.empty())
                    response += std::format("restart-reasons={}\n", join_restart_reasons(record.restart_reasons));
            }
            return response;
        }
    };
}
