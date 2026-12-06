module tailscale.netlink_worker;

namespace tailscale::wireguard_tun_detail {
    auto uses_native_tun_fd() noexcept -> bool { return false; }
}
