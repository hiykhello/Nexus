module;
#include <csignal>

module cli.rule_watch_client;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    Signals::Signals() noexcept {
        interrupt = std::signal(SIGINT, stop_rule_watch);
        terminate = std::signal(SIGTERM, stop_rule_watch);
    }

    Signals::~Signals() {
        if (interrupt != SIG_ERR) std::signal(SIGINT, interrupt);
        if (terminate != SIG_ERR) std::signal(SIGTERM, terminate);
    }

    auto Signals::installed() const noexcept -> bool {
        return interrupt != SIG_ERR && terminate != SIG_ERR;
    }

    struct WatchSignalArm::Impl {
        corosio::io_context* ctx_ = nullptr;
        std::stop_source arm_stop_;
        bool active_ = false;
    };

    WatchSignalArm::WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int, bool watch_mode)
        : impl_(std::make_unique<Impl>()) {
        impl_->ctx_ = &ctx;
        if (!watch_mode) return;
        impl_->active_ = true;
        auto fallback = [](std::stop_source& s, std::stop_token tk) -> capy::task<> {
            while (!tk.stop_requested()) {
                if (interrupted.load(std::memory_order_acquire)) { s.request_stop(); co_return; }
                auto [ec] = co_await corosio::delay(std::chrono::milliseconds(50));
                if (ec) co_return;
            }
        };
        capy::run_async(ctx.get_executor(), impl_->arm_stop_.get_token(),
            [this]() noexcept { impl_->active_ = false; },
            [this](std::exception_ptr) noexcept { impl_->active_ = false; })(fallback(stop, impl_->arm_stop_.get_token()));
    }

    auto WatchSignalArm::disarm() noexcept -> void {
        if (impl_) impl_->arm_stop_.request_stop();
    }

    WatchSignalArm::~WatchSignalArm() {
        disarm();
        if (!impl_) return;
        while (impl_->active_ && impl_->ctx_) {
            if (impl_->ctx_->stopped()) impl_->ctx_->restart();
            if (!impl_->ctx_->poll() && !impl_->ctx_->run_one()) break;
        }
    }

    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        while (!interrupted.load(std::memory_order_acquire)) {
            auto const now = std::chrono::steady_clock::now();
            if (now >= next) break;
            auto const slice = std::min(next, now + std::chrono::milliseconds(50));
            if (watch.client) {
                auto& ctx = watch.client->executor();
                bool done = false;
                auto waiter = [](std::chrono::steady_clock::time_point dl) -> capy::task<> {
                    (void)co_await corosio::delay(dl);
                };
                ctx.restart();
                capy::run_async(ctx.get_executor(),
                    [&]() noexcept { done = true; ctx.stop(); },
                    [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(slice));
                while (!done) {
                    if (ctx.stopped()) ctx.restart();
                    if (!ctx.run() && !ctx.stopped()) break;
                }
            } else {
                std::mutex mu;
                std::condition_variable cv;
                std::unique_lock lk(mu);
                (void)cv.wait_until(lk, slice, [] { return interrupted.load(std::memory_order_acquire) != 0; });
            }
        }
    }
}
