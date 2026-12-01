module relay;
import std;
import config;

namespace relay {
    auto make_trojan_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>,
        std::optional<HttpUpgradeTransport>, std::optional<GrpcTransport>,
        std::optional<config::InboundMultiplexConfig>, std::optional<config::FallbackTarget>,
        std::span<std::pair<std::string, config::FallbackTarget> const>, InboundTlsRuntime const&)
        -> std::expected<InboundFactory, std::string> {
        return std::unexpected("Trojan inbound is unavailable in this build");
    }
}
