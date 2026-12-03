// Enabled VPN DNS bridge translating relay::endpoints::VpnDnsRegistry snapshots into CLI DNS lookup data.
module cli.vpn_dns_bridge;
import std;
import config;
import cli.dns_endpoint_transports;
import platform.ip_address;
import relay.endpoints.vpn_dns_registry;

namespace cli {
    namespace {
        struct BridgeState {
            std::mutex mu;
            std::map<std::pair<config::DnsServerKind, std::string>, std::string> aliases;
        };

        auto bridge_state() -> BridgeState& {
            static BridgeState state;
            return state;
        }

        auto parse_vpn_dns_endpoint(std::string_view raw) noexcept -> std::optional<VpnDnsEndpoint> {
            if (raw.empty()) return std::nullopt;
            if (auto ip = platform::parse_ip_address(raw))
                return VpnDnsEndpoint{*ip, 53};
            if (auto hp = platform::split_host_port(raw, false)) {
                if (auto ip = platform::parse_ip_address(hp->host))
                    return VpnDnsEndpoint{*ip, hp->port ? hp->port : std::uint16_t{53}};
            }
            return std::nullopt;
        }

        auto lookup_bridged_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag)
            -> std::optional<VpnDnsSnapshotData> {
            if (kind != config::DnsServerKind::openvpn && kind != config::DnsServerKind::openconnect)
                return std::nullopt;
            if (endpoint_tag.empty()) return std::nullopt;

            auto snap = relay::endpoints::lookup_vpn_dns(endpoint_tag);
            if (!snap) {
                std::string mapped;
                {
                    auto& st = bridge_state();
                    std::lock_guard lk(st.mu);
                    if (auto it = st.aliases.find({kind, std::string(endpoint_tag)}); it != st.aliases.end())
                        mapped = it->second;
                }
                if (!mapped.empty() && mapped != endpoint_tag)
                    snap = relay::endpoints::lookup_vpn_dns(mapped);
            }
            if (!snap) return std::nullopt;

            VpnDnsSnapshotData out;
            out.servers.reserve(snap->servers.size());
            for (auto const& raw : snap->servers) {
                if (auto ep = parse_vpn_dns_endpoint(raw))
                    out.servers.push_back(*ep);
            }
            out.search_domains = snap->search_domains;
            if (out.servers.empty() && out.search_domains.empty()) return std::nullopt;
            return out;
        }
    }

    auto install_vpn_dns_bridge() -> void {
        register_vpn_dns_lookup(VpnDnsLookup{&lookup_bridged_vpn_dns});
    }

    auto ensure_vpn_dns_bridge_registered() noexcept -> void {
        static std::once_flag once;
        std::call_once(once, []() noexcept {
            try { install_vpn_dns_bridge(); } catch (...) {}
        });
    }

    auto sync_vpn_dns_endpoints(config::Config const& cfg) -> void {
        auto& st = bridge_state();
        std::lock_guard lk(st.mu);
        for (auto const& ep : cfg.endpoints) {
            if (ep.name.empty()) continue;
            if (ep.kind == config::EndpointKind::openvpn_client) {
                auto const& c = std::get<config::OpenVpnClientEndpoint>(ep.config);
                auto key = relay::endpoints::endpoint_dns_key(c.l3.interface_name, c.server_name, c.host);
                if (!key.empty())
                    st.aliases.insert_or_assign({config::DnsServerKind::openvpn, ep.name}, std::move(key));
            } else if (ep.kind == config::EndpointKind::openconnect) {
                auto const& c = std::get<config::OpenConnectEndpoint>(ep.config);
                auto key = relay::endpoints::endpoint_dns_key(c.l3.interface_name, c.server_name, c.host);
                if (!key.empty())
                    st.aliases.insert_or_assign({config::DnsServerKind::openconnect, ep.name}, std::move(key));
            }
        }
    }

    auto clear_vpn_dns_endpoints() noexcept -> void {
        auto& st = bridge_state();
        std::lock_guard lk(st.mu);
        st.aliases.clear();
    }

    auto vpn_dns_bridge_available() noexcept -> bool { return true; }
}
