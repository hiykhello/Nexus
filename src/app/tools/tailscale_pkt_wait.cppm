// Portable event-driven packet-loop waiter interface for Tailscale endpoints.
export module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

export namespace cli::tailscale_endpoint {
    class PktWaiter {
        struct Impl;
        std::unique_ptr<Impl> impl_;
    public:
        PktWaiter();
        ~PktWaiter();
        PktWaiter(PktWaiter const&) = delete;
        auto operator=(PktWaiter const&) -> PktWaiter& = delete;

        auto init(corosio::io_context& ctx) noexcept -> void;
        auto notify() noexcept -> void;
        auto wait(corosio::io_context& ctx, std::array<int, 2> fds,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool>;
        auto cancel() noexcept -> void;
        auto close() noexcept -> void;
    };
}
