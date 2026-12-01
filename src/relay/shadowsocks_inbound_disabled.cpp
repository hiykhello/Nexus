module relay;
import std;
import config;

namespace relay {
    auto make_shadowsocks_inbound_factory(std::span<std::uint8_t const>,
        std::span<ShadowsocksUserKey const>, ShadowsocksCipher,
        std::optional<config::InboundMultiplexConfig>) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("Shadowsocks 2022 inbound is unavailable in this build");
    }
}
