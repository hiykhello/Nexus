module relay;
import std;
import config;

namespace relay::endpoints {
    auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const&, std::uint64_t, RawL3Callbacks)
        -> std::expected<RawL3Session, std::string> {
        return std::unexpected("OpenVPN system TUN is unavailable in this build");
    }
}
