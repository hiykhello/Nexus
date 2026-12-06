// Windows no-op stub for TunEventWait.
export module cli.tun_event_wait;
import std;
import corosio;
import udp;

export namespace cli::tun_enabled {
    struct UdpWatchKey {
        bool is_v6 = false;
        bool is_alias = false;
        udp::FlowId flow = 0;
    };

    class TunEventWait {
    public:
        TunEventWait() noexcept = default;
        TunEventWait(TunEventWait const&) = delete;
        auto operator=(TunEventWait const&) -> TunEventWait& = delete;
        ~TunEventWait() = default;

        auto start(corosio::io_context&, int, int = -1) -> void {}
        auto stop_uring() noexcept -> void {}
        auto notify_async() const noexcept -> void {}
        auto wake_local() noexcept -> void {}
        auto drain_wake() noexcept -> void {}
        auto arm() -> void {}
        [[nodiscard]] auto has_udp_epoll() const noexcept -> bool { return false; }
        auto watch_udp(std::array<int, 2>, UdpWatchKey) -> void {}
        auto unwatch_udp(std::array<int, 2>) noexcept -> void {}

        template<class Fn>
        auto drain_ready_udp(Fn&&) -> bool { return false; }

        auto stop() noexcept -> void {}
    };
}
