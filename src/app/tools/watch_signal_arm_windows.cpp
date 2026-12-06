module;
#include <csignal>

module cli.watch_signal_arm;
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

    WatchSignalArm::WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int, bool watch_mode)
        : ctx_(&ctx) {
        if (!watch_mode) return;
        active_ = true;
        auto fallback = [](std::stop_source& s, std::stop_token tk) -> capy::task<> {
            while (!tk.stop_requested()) {
                if (interrupted.load(std::memory_order_acquire)) { s.request_stop(); co_return; }
                auto [ec] = co_await corosio::delay(std::chrono::milliseconds(50));
                if (ec) co_return;
            }
        };
        capy::run_async(ctx.get_executor(), arm_stop_.get_token(),
            [this]() noexcept { active_ = false; },
            [this](std::exception_ptr) noexcept { active_ = false; })(fallback(stop, arm_stop_.get_token()));
    }

    auto WatchSignalArm::disarm() noexcept -> void {
        arm_stop_.request_stop();
    }

    WatchSignalArm::~WatchSignalArm() {
        disarm();
        while (active_ && ctx_) {
            if (ctx_->stopped()) ctx_->restart();
            if (!ctx_->poll() && !ctx_->run_one()) break;
        }
    }
}
