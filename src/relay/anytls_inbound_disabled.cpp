module relay;
import std;

namespace relay {
    auto make_anytls_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>,
        std::optional<HttpUpgradeTransport>, std::optional<GrpcTransport>,
        InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("AnyTLS inbound is unavailable in this build");
    }
}
