// Runtime bridge connecting cli.dns_endpoint_transports to relay::endpoints::VpnDnsRegistry.
export module cli.vpn_dns_bridge;
import std;
import config;

export namespace cli {
    // Registers the built-in VPN DNS lookup bridge once per process.
    auto ensure_vpn_dns_bridge_registered() noexcept -> void;
    // Unconditionally installs the built-in VPN DNS lookup bridge.
    auto install_vpn_dns_bridge() -> void;
    // Records endpoint tag -> relay::endpoints::endpoint_dns_key aliases from active config.
    auto sync_vpn_dns_endpoints(config::Config const& cfg) -> void;
    // Clears recorded endpoint tag aliases.
    auto clear_vpn_dns_endpoints() noexcept -> void;
    // True when built with openvpn or openconnect runtime support.
    [[nodiscard]] auto vpn_dns_bridge_available() noexcept -> bool;
}
