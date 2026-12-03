// Enabled VPN DNS bridge translating relay::endpoints::VpnDnsRegistry snapshots into CLI DNS lookup data.
module cli.vpn_dns_bridge;
import std;
import config;
import cli.dns_endpoint_transports;
import platform.ip_address;
import relay.endpoints.vpn_dns_registry;

namespace cli {
    namespace {
        struct AliasEntry {
            std::string legacy_key;
            std::uint64_t generation = 0;
            bool ambiguous = false;
        };

        struct BridgeState {
            std::mutex mu;
            std::uint64_t generation = 0;
            std::map<std::pair<config::DnsServerKind, std::string>, AliasEntry> aliases;
        };

        auto to_vpn_kind(config::DnsServerKind kind) noexcept -> std::optional<relay::endpoints::VpnDnsKind> {
            if (kind == config::DnsServerKind::openvpn) return relay::endpoints::VpnDnsKind::openvpn;
            if (kind == config::DnsServerKind::openconnect) return relay::endpoints::VpnDnsKind::openconnect;
            return std::nullopt;
        }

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
            auto vpn_kind = to_vpn_kind(kind);
            if (!vpn_kind || endpoint_tag.empty()) return std::nullopt;

            // 1. Collision-free keyed (kind, tag) lookup first.
            auto snap = relay::endpoints::lookup_vpn_dns(*vpn_kind, endpoint_tag);
            if (!snap) {
                std::optional<AliasEntry> alias;
                bool shadowed_by_other_kind = false;
                {
                    auto& st = bridge_state();
                    std::lock_guard lk(st.mu);
                    if (auto it = st.aliases.find({kind, std::string(endpoint_tag)}); it != st.aliases.end())
                        alias = it->second;
                    auto other_kind = kind == config::DnsServerKind::openvpn
                        ? config::DnsServerKind::openconnect : config::DnsServerKind::openvpn;
                    shadowed_by_other_kind = st.aliases.contains({other_kind, std::string(endpoint_tag)});
                }
                // 2. Direct unkeyed tag fallback only when unambiguous across kinds.
                if (!shadowed_by_other_kind && (!alias || !alias->ambiguous))
                    snap = relay::endpoints::lookup_vpn_dns(endpoint_tag);
                // 3. Legacy (interface/SNI/host) alias fallback only when uniquely owned by this tag.
                if (!snap && alias && !alias->ambiguous && !alias->legacy_key.empty() && alias->legacy_key != endpoint_tag)
                    snap = relay::endpoints::lookup_vpn_dns(alias->legacy_key);
            }
            if (!snap) return std::nullopt;

            VpnDnsSnapshotData out;
            out.servers.reserve(snap->servers.size());
            for (auto const& raw : snap->servers) {
                if (auto ep = parse_vpn_dns_endpoint(raw))
                    out.servers.push_back(*ep);
            }
            out.search_domains = snap->search_domains;
            out.is_default = snap->is_default;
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
        auto const gen = ++st.generation;
        std::map<std::pair<config::DnsServerKind, std::string>, AliasEntry> next;
        std::map<std::string, std::size_t> legacy_counts;
        for (auto const& ep : cfg.endpoints) {
            if (ep.name.empty()) continue;
            if (ep.kind == config::EndpointKind::openvpn_client) {
                auto const& c = std::get<config::OpenVpnClientEndpoint>(ep.config);
                auto key = relay::endpoints::endpoint_dns_key(c.l3.interface_name, c.server_name, c.host);
                if (!key.empty()) ++legacy_counts[key];
                next.insert_or_assign({config::DnsServerKind::openvpn, ep.name}, AliasEntry{std::move(key), gen, false});
            } else if (ep.kind == config::EndpointKind::openconnect) {
                auto const& c = std::get<config::OpenConnectEndpoint>(ep.config);
                auto key = relay::endpoints::endpoint_dns_key(c.l3.interface_name, c.server_name, c.host);
                if (!key.empty()) ++legacy_counts[key];
                next.insert_or_assign({config::DnsServerKind::openconnect, ep.name}, AliasEntry{std::move(key), gen, false});
            }
        }
        for (auto& [_, entry] : next) {
            if (!entry.legacy_key.empty() && legacy_counts[entry.legacy_key] > 1) entry.ambiguous = true;
        }
        // Replace atomically so removed/renamed VPN endpoints cannot leak stale aliases across reloads.
        st.aliases = std::move(next);
    }

    auto clear_vpn_dns_endpoints() noexcept -> void {
        auto& st = bridge_state();
        std::lock_guard lk(st.mu);
        st.aliases.clear();
    }

    auto vpn_dns_bridge_available() noexcept -> bool { return true; }
}
