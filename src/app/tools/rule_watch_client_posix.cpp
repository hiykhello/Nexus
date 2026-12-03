module;
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.rule_watch_client;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    Signals::Signals() noexcept {
        int fds[2]{-1, -1};
#if defined(__linux__)
        if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0) {
#else
        if (::pipe(fds) == 0) {
            for (int fd : fds) {
                int const fl = ::fcntl(fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
            }
#endif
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

    struct WatchSignalArm::Impl {
        corosio::io_context* ctx_ = nullptr;
        std::optional<corosio::posix_stream_descriptor> desc_;
        std::stop_source arm_stop_;
        bool active_ = false;
    };

    WatchSignalArm::WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int wake_fd, bool watch_mode)
        : impl_(std::make_unique<Impl>()) {
        impl_->ctx_ = &ctx;
        if (wake_fd >= 0) {
            int const dup_fd = ::fcntl(wake_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                int const fl = ::fcntl(dup_fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
                impl_->desc_.emplace(ctx);
                if (!impl_->desc_->assign(dup_fd)) {
                    impl_->active_ = true;
                    auto waiter = [](corosio::posix_stream_descriptor& d, std::stop_source& s) -> capy::task<> {
                        (void)co_await d.wait(corosio::wait_type::read);
                        if (interrupted.load(std::memory_order_acquire)) s.request_stop();
                    };
                    capy::run_async(ctx.get_executor(),
                        [this]() noexcept { impl_->active_ = false; },
                        [this](std::exception_ptr) noexcept { impl_->active_ = false; })(waiter(*impl_->desc_, stop));
                    return;
                }
                ::close(dup_fd);
                impl_->desc_.reset();
            }
        }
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
        if (!impl_) return;
        if (impl_->desc_) impl_->desc_->close();
        impl_->arm_stop_.request_stop();
    }

    WatchSignalArm::~WatchSignalArm() {
        disarm();
        if (!impl_) return;
        while (impl_->active_ && impl_->ctx_) {
            if (impl_->ctx_->stopped()) impl_->ctx_->restart();
            if (!impl_->ctx_->poll() && !impl_->ctx_->run_one()) break;
        }
        impl_->desc_.reset();
    }

    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
        if (watch.client && watch.wake_fd >= 0) {
            int const dup_fd = ::fcntl(watch.wake_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                int const fl = ::fcntl(dup_fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
                auto& ctx = watch.client->executor();
                corosio::posix_stream_descriptor desc(ctx);
                if (!desc.assign(dup_fd)) {
                    bool done = false;
                    auto waiter = [](corosio::posix_stream_descriptor& d,
                                     std::chrono::steady_clock::time_point dl) -> capy::task<> {
                        (void)co_await corosio::timeout(d.wait(corosio::wait_type::read), dl);
                    };
                    ctx.restart();
                    capy::run_async(ctx.get_executor(),
                        [&]() noexcept { done = true; ctx.stop(); },
                        [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(desc, next));
                    while (!done) {
                        if (ctx.stopped()) ctx.restart();
                        if (!ctx.run() && !ctx.stopped()) break;
                    }
                    return;
                }
                ::close(dup_fd);
            }
        }
        while (!interrupted.load(std::memory_order_acquire)) {
            auto const now = std::chrono::steady_clock::now();
            if (now >= next) break;
            if (watch.wake_fd >= 0) {
                auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(next - now).count();
                int const ms = static_cast<int>(std::clamp<long long>(rem, 1, 60000));
                pollfd pfd{watch.wake_fd, POLLIN, 0};
                (void)::poll(&pfd, 1, ms);
            } else {
                auto const slice = std::min(next, now + std::chrono::milliseconds(50));
                std::mutex mu;
                std::condition_variable cv;
                std::unique_lock lk(mu);
                (void)cv.wait_until(lk, slice, [] { return interrupted.load(std::memory_order_acquire) != 0; });
            }
        }
    }
}
