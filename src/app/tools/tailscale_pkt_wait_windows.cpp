// Windows executor-posted async_event PktWaiter for Tailscale endpoints.
module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    PktWaiter::PktWaiter() = default;
    PktWaiter::~PktWaiter() { close(); }

    auto PktWaiter::init(io::io_context& c) noexcept -> void {
        if (!state_) return;
        std::lock_guard lk(state_->mu);
        if (!state_->closed.load(std::memory_order_acquire)) state_->ctx = &c;
    }

    auto PktWaiter::notify() noexcept -> void {
        if (!state_) return;
        state_->pending.store(true, std::memory_order_release);
        io::io_context* target = nullptr;
        {
            std::lock_guard lk(state_->mu);
            if (state_->closed.load(std::memory_order_acquire) || !state_->ctx ||
                state_->queued.exchange(true, std::memory_order_acq_rel)) return;
            target = state_->ctx;
        }
        std::weak_ptr<State> weak = state_;
        try {
            capy::run_async(target->get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                [](std::weak_ptr<State> w) -> capy::task<> {
                    if (auto s = w.lock()) {
                        s->queued.store(false, std::memory_order_release);
                        s->ev.set();
                    }
                    co_return;
                }(std::move(weak)));
        } catch (...) {
            state_->queued.store(false, std::memory_order_release);
        }
    }

    auto PktWaiter::wait(io::io_context& ctx, std::array<int, 2>,
                         std::chrono::steady_clock::time_point until, std::uint64_t) -> capy::task<bool> {
        init(ctx);
        if (!state_ || state_->closed.load(std::memory_order_acquire)) co_return false;
        if (state_->pending.exchange(false, std::memory_order_acq_rel)) {
            co_return !state_->closed.load(std::memory_order_acquire);
        }
        state_->ev.clear();
        if (state_->pending.exchange(false, std::memory_order_acq_rel)) {
            co_return !state_->closed.load(std::memory_order_acquire);
        }
        (void)co_await io::timeout(state_->ev.wait(), until);
        state_->pending.store(false, std::memory_order_release);
        co_return state_ && !state_->closed.load(std::memory_order_acquire);
    }

    auto PktWaiter::cancel() noexcept -> void {
        if (!state_) return;
        state_->closed.store(true, std::memory_order_release);
        state_->pending.store(true, std::memory_order_release);
        io::io_context* target = nullptr;
        {
            std::lock_guard lk(state_->mu);
            if (!state_->ctx || state_->queued.exchange(true, std::memory_order_acq_rel)) return;
            target = state_->ctx;
        }
        std::weak_ptr<State> weak = state_;
        try {
            capy::run_async(target->get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                [](std::weak_ptr<State> w) -> capy::task<> {
                    if (auto s = w.lock()) {
                        s->queued.store(false, std::memory_order_release);
                        s->ev.set();
                    }
                    co_return;
                }(std::move(weak)));
        } catch (...) {
            state_->queued.store(false, std::memory_order_release);
        }
    }

    auto PktWaiter::close() noexcept -> void {
        if (!state_) return;
        {
            std::lock_guard lk(state_->mu);
            state_->closed.store(true, std::memory_order_release);
            state_->ctx = nullptr;
        }
        state_->ev.set();
    }
}
