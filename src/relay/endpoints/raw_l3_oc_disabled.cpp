module relay;
import std;
import config;

namespace relay::endpoints {
    auto make_openconnect_raw_l3(config::OpenConnectEndpoint const&, std::uint64_t, RawL3Callbacks)
        -> std::expected<std::unique_ptr<RawL3Session>, std::string> {
        return std::unexpected("OpenConnect system TUN is unavailable in this build");
    }
}
