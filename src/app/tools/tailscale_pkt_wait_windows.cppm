// Windows executor-posted async_event packet-loop waiter for Tailscale endpoints.
export module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

export namespace cli::tailscale_endpoint {
    class PktWaiter {
        struct State {
            std::mutex mu;
            corosio::io_context* ctx = nullptr;
            capy::async_event ev;
            std::atomic_bool closed{false};
            std::atomic_bool pending{false};
            std::atomic_bool queued{false};
        };
        std::shared_ptr<State> state_ = std::make_shared<State>();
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
