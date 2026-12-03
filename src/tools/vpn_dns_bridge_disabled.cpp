// Disabled VPN DNS bridge stub used when neither openvpn nor openconnect feature is enabled.
module cli.vpn_dns_bridge;
import config;

namespace cli {
    auto ensure_vpn_dns_bridge_registered() noexcept -> void {}
    auto install_vpn_dns_bridge() -> void {}
    auto sync_vpn_dns_endpoints(config::Config const&) -> void {}
    auto clear_vpn_dns_endpoints() noexcept -> void {}
    auto vpn_dns_bridge_available() noexcept -> bool { return false; }
}
