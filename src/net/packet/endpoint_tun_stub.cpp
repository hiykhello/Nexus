// Non-desktop OS stub (Android/iOS) failing closed cleanly for endpoint system TUN.
module packet.endpoint_tun;
import std;

namespace packet::endpoint_tun_detail {
    auto open_platform_backend(EndpointTunConfig const&, TunRoutePlan const&, bool*)
        -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string> {
        return std::unexpected("endpoint system #true TUN requires Linux, macOS, or Windows; use host VPN service on mobile platforms");
    }
}
