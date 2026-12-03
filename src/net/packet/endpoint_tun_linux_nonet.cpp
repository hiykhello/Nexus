// Linux fallback when tun/network netlink feature is disabled (e.g. embedded/sidecar profiles).
module packet.endpoint_tun;
import std;

namespace packet::endpoint_tun_detail {
    auto open_platform_backend(EndpointTunConfig const&, TunRoutePlan const&)
        -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string> {
        return std::unexpected("Linux endpoint system TUN requires tun/network feature");
    }
}
