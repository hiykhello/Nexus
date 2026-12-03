// Windows executor-posted async_event PktWaiter for Tailscale endpoints.
module;
#include <boost/capy/ex/async_event.hpp>

module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    struct PktWaiter::Impl {
        struct State {
            std::mutex mu;
            io::io_context* ctx = nullptr;
            capy::async_event ev;
            std::atomic_bool closed{false};
            std::atomic_bool pending{false};
            std::atomic_bool queued{false};
        };
        std::shared_ptr<State> state_ = std::make_shared<State>();

        auto init(io::io_context& c) noexcept -> void {
            if (!state_) return;
            std::lock_guard lk(state_->mu);
            if (!state_->closed.load(std::memory_order_acquire)) state_->ctx = &c;
        }
        auto notify() noexcept -> void {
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
        auto wait(io::io_context& ctx, std::array<int, 2>,
                  std::chrono::steady_clock::time_point until, std::uint64_t = 0) -> capy::task<bool> {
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
        auto cancel() noexcept -> void {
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
        auto close() noexcept -> void {
            if (!state_) return;
            {
                std::lock_guard lk(state_->mu);
                state_->closed.store(true, std::memory_order_release);
                state_->ctx = nullptr;
            }
            state_->ev.set();
        }
    };

    PktWaiter::PktWaiter() : impl_(std::make_unique<Impl>()) {}
    PktWaiter::~PktWaiter() { close(); }
    auto PktWaiter::init(io::io_context& ctx) noexcept -> void { impl_->init(ctx); }
    auto PktWaiter::notify() noexcept -> void { impl_->notify(); }
    auto PktWaiter::wait(io::io_context& ctx, std::array<int, 2> fds,
                         std::chrono::steady_clock::time_point until, std::uint64_t tun_gen) -> capy::task<bool> {
        return impl_->wait(ctx, fds, until, tun_gen);
    }
    auto PktWaiter::cancel() noexcept -> void { impl_->cancel(); }
    auto PktWaiter::close() noexcept -> void { if (impl_) impl_->close(); }
}
