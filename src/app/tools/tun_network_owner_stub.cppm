// Non-Linux stub interface for strict TUN network owner (no POSIX/netlink dependencies).
export module cli.tun_network_owner;
import std;

export namespace cli::tun_enabled {
    class StrictTunOwner {
    public:
        StrictTunOwner() = default;
        StrictTunOwner(StrictTunOwner const&) = delete;
        auto operator=(StrictTunOwner const&) -> StrictTunOwner& = delete;
        ~StrictTunOwner();
        auto healthy() const noexcept -> bool;
        auto stop() noexcept -> bool;
    };

    auto run_strict_tun_owner() -> int;
}
