// Tailscale, OpenVPN, and OpenConnect DNS transports and active DNS context snapshot helpers.
export module cli.dns_endpoint_transports;
import std;
import config;
import dns.corosio_query;
import functional;
import platform.ip_address;
import rules;

export namespace cli {
    struct VpnDnsEndpoint {
        platform::IpAddress address{};
        std::uint16_t port = 53;
        auto operator==(VpnDnsEndpoint const&) const -> bool = default;
    };

    struct VpnDnsSnapshotData {
        std::vector<VpnDnsEndpoint> servers;
        std::vector<std::string> search_domains;
        auto operator==(VpnDnsSnapshotData const&) const -> bool = default;
    };

    using VpnDnsLookup = functional::copyable_function<
        std::optional<VpnDnsSnapshotData>(config::DnsServerKind kind, std::string_view endpoint_tag)>;

    // Registers a runtime callback supplying pushed DNS servers & search domains for
    // OpenVPN and OpenConnect endpoints (e.g., bridged to relay::endpoints::VpnDnsSnapshot).
    auto register_vpn_dns_lookup(VpnDnsLookup lookup) -> void;
    auto clear_vpn_dns_lookup() noexcept -> void;
    [[nodiscard]] auto lookup_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag)
        -> std::optional<VpnDnsSnapshotData>;

    struct ActiveDnsContextSnapshot {
        std::vector<std::string> owned_strings;
        std::vector<rules::DnsServerAddress> server_addresses;
        std::vector<rules::DnsSearchDomain> search_domains;
    };

    [[nodiscard]] auto collect_active_dns_context(config::DnsRouting const& routing)
        -> ActiveDnsContextSnapshot;

    [[nodiscard]] auto prepare_endpoint_dns_transport(config::DnsServer const& server)
        -> std::expected<dns::detail::ProtectedQuery, std::string>;
}
