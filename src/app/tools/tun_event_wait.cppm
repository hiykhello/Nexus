// Event-driven descriptor & epoll wake helper for the TUN pump loop.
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
        struct Impl;
        std::unique_ptr<Impl> impl_;

        [[nodiscard]] auto drain_ready_udp_batch(std::span<UdpWatchKey> out) -> std::size_t;
    public:
        TunEventWait() noexcept;
        TunEventWait(TunEventWait const&) = delete;
        auto operator=(TunEventWait const&) -> TunEventWait& = delete;
        ~TunEventWait();

        auto start(corosio::io_context& io, int tun_fd, int uring_fd = -1) -> void;
        auto stop_uring() noexcept -> void;
        auto notify_async() const noexcept -> void;
        auto wake_local() noexcept -> void;
        auto drain_wake() noexcept -> void;
        auto arm() -> void;
        [[nodiscard]] auto has_udp_epoll() const noexcept -> bool;
        auto watch_udp(std::array<int, 2> fds, UdpWatchKey key) -> void;
        auto unwatch_udp(std::array<int, 2> fds) noexcept -> void;

        template<class Fn>
        auto drain_ready_udp(Fn&& fn) -> bool {
            std::array<UdpWatchKey, 64> batch{};
            std::size_t const n = drain_ready_udp_batch(batch);
            if (n == 0) return false;
            for (std::size_t i = 0; i < n; ++i) fn(batch[i]);
            return true;
        }

        auto stop() noexcept -> void;
    };
}
