module relay;
import std;
import config;

namespace relay {
    auto make_vless_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, bool, std::optional<RealityInbound>,
        std::span<std::string const>, std::optional<HttpUpgradeTransport>,
        std::optional<GrpcTransport>, std::optional<config::InboundMultiplexConfig>,
        InboundTlsRuntime const&, std::string_view, std::optional<net::finalmask::Config>) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("VLESS inbound is unavailable in this build");
    }
}
