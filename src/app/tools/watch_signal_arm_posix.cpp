module;
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.watch_signal_arm;
import std;
import capy;
import cli.posix_pipe;
import corosio;

namespace cli::rule_fetch_detail {
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };
    }

    Signals::Signals() noexcept {
        int fds[2]{-1, -1};
        if (cli::create_nonblock_cloexec_pipe(fds)) {
            rd_ = fds[0];
            wr_ = fds[1];
            watch_wake_wr.store(wr_, std::memory_order_seq_cst);
        }
        interrupt = std::signal(SIGINT, stop_rule_watch);
        terminate = std::signal(SIGTERM, stop_rule_watch);
    }

    Signals::~Signals() {
        if (interrupt != SIG_ERR) std::signal(SIGINT, interrupt);
        if (terminate != SIG_ERR) std::signal(SIGTERM, terminate);
        if (wr_ >= 0) {
            int expected = wr_;
            (void)watch_wake_wr.compare_exchange_strong(expected, -1, std::memory_order_seq_cst);
            while (watch_wake_inflight.load(std::memory_order_seq_cst) != 0)
                std::this_thread::yield();
            ::close(wr_);
        }
        if (rd_ >= 0) ::close(rd_);
    }

    auto Signals::installed() const noexcept -> bool {
        return interrupt != SIG_ERR && terminate != SIG_ERR;
    }

    WatchSignalArm::WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int wake_fd, bool watch_mode)
        : ctx_(&ctx) {
        if (wake_fd >= 0) {
            ScopedFd dup_fd{::fcntl(wake_fd, F_DUPFD_CLOEXEC, 0)};
            if (dup_fd.fd >= 0) {
                int const fl = ::fcntl(dup_fd.fd, F_GETFL, 0);
                if (fl >= 0 && ::fcntl(dup_fd.fd, F_SETFL, fl | O_NONBLOCK) == 0) {
                    try {
                        desc_.emplace(ctx);
                        if (!desc_->assign(dup_fd.fd)) {
                            (void)dup_fd.release();
                            active_ = true;
                            auto waiter = [](corosio::posix_stream_descriptor& d, std::stop_source& s) -> capy::task<> {
                                (void)co_await d.wait(corosio::wait_type::read);
                                if (interrupted.load(std::memory_order_acquire)) s.request_stop();
                            };
                            capy::run_async(ctx.get_executor(),
                                [this]() noexcept { active_ = false; },
                                [this](std::exception_ptr) noexcept { active_ = false; })(waiter(*desc_, stop));
                            return;
                        }
                        desc_.reset();
                    } catch (...) {
                        desc_.reset();
                    }
                }
            }
        }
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
        if (desc_) desc_->close();
        arm_stop_.request_stop();
    }

    WatchSignalArm::~WatchSignalArm() {
        disarm();
        while (active_ && ctx_) {
            if (ctx_->stopped()) ctx_->restart();
            if (!ctx_->poll() && !ctx_->run_one()) break;
        }
        desc_.reset();
    }
}
