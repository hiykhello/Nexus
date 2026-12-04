// Linux fallback when tun/network netlink feature is disabled (e.g. embedded/sidecar profiles).
module packet.endpoint_tun;
import std;

namespace packet {
    auto has_physical_underlay_route(std::uint8_t, std::array<std::uint8_t, 16> const&) noexcept -> std::optional<bool> {
        return std::nullopt;
    }
    namespace endpoint_tun_detail {
        auto open_platform_backend(EndpointTunConfig const&, TunRoutePlan const&, bool* cleanup_drained_out)
            -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string> {
            if (cleanup_drained_out) *cleanup_drained_out = true;
            return std::unexpected("Linux endpoint system TUN requires tun/network feature");
        }
    }
}
