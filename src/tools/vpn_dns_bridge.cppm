// Runtime bridge connecting cli.dns_endpoint_transports to relay::endpoints::VpnDnsRegistry.
export module cli.vpn_dns_bridge;
import std;
import config;

export namespace cli {
    // Registers the built-in VPN DNS lookup bridge once per process.
    auto ensure_vpn_dns_bridge_registered() noexcept -> void;
    // Unconditionally installs the built-in VPN DNS lookup bridge.
    auto install_vpn_dns_bridge() -> void;
    // Retires all VPN DNS snapshots published under a retired/failed config generation.
    auto retire_vpn_dns_generation(std::uint64_t config_generation) noexcept -> void;
    // Sets the thread-local VPN DNS config generation for outbound factory construction; returns previous.
    auto swap_vpn_dns_config_generation(std::uint64_t config_generation) noexcept -> std::uint64_t;
    // True when built with openvpn or openconnect runtime support.
    [[nodiscard]] auto vpn_dns_bridge_available() noexcept -> bool;

    class ScopedVpnDnsBuildGeneration {
        std::uint64_t prev_;
    public:
        explicit ScopedVpnDnsBuildGeneration(std::uint64_t generation) noexcept
            : prev_(swap_vpn_dns_config_generation(generation)) {}
        ~ScopedVpnDnsBuildGeneration() { (void)swap_vpn_dns_config_generation(prev_); }
        ScopedVpnDnsBuildGeneration(ScopedVpnDnsBuildGeneration const&) = delete;
        auto operator=(ScopedVpnDnsBuildGeneration const&) -> ScopedVpnDnsBuildGeneration& = delete;
    };
}
