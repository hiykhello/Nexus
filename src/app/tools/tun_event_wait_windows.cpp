module cli.tun_event_wait;
import std;
import corosio;
import udp;

namespace cli::tun_enabled {
    struct TunEventWait::Impl {};

    TunEventWait::TunEventWait() noexcept = default;
    TunEventWait::~TunEventWait() = default;

    auto TunEventWait::start(corosio::io_context&, int, int) -> void {}
    auto TunEventWait::stop_uring() noexcept -> void {}
    auto TunEventWait::notify_async() const noexcept -> void {}
    auto TunEventWait::wake_local() noexcept -> void {}
    auto TunEventWait::drain_wake() noexcept -> void {}
    auto TunEventWait::arm() -> void {}
    auto TunEventWait::has_udp_epoll() const noexcept -> bool { return false; }
    auto TunEventWait::watch_udp(std::array<int, 2>, UdpWatchKey) -> void {}
    auto TunEventWait::unwatch_udp(std::array<int, 2>) noexcept -> void {}
    auto TunEventWait::drain_ready_udp_batch(std::span<UdpWatchKey>) -> std::size_t { return 0; }
    auto TunEventWait::stop() noexcept -> void {}
}
