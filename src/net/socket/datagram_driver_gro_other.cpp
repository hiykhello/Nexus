module net.datagram_driver;

namespace net::datagram_detail {
    auto supports_udp_gro() noexcept -> bool { return false; }
}
