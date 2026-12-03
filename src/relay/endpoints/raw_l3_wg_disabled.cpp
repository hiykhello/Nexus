module relay;
import std;
import config;

namespace relay::endpoints {
    auto make_wireguard_raw_l3(config::WireGuardEndpoint const&, RawL3Callbacks)
        -> std::expected<std::unique_ptr<RawL3Session>, std::string> {
        return std::unexpected("WireGuard system TUN is unavailable in this build");
    }
}
