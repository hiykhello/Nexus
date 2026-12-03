// Non-Linux stub implementation for strict TUN network owner.
module cli.tun_network_owner;
import std;

namespace cli::tun_enabled {
    StrictTunOwner::~StrictTunOwner() = default;
    auto StrictTunOwner::healthy() const noexcept -> bool { return false; }
    auto StrictTunOwner::stop() noexcept -> bool { return true; }

    auto run_strict_tun_owner() -> int {
        auto ec = std::make_error_code(std::errc::operation_not_supported);
        std::cerr << "strict TUN network owner: " << ec.message() << '\n';
        return 2;
    }
}
