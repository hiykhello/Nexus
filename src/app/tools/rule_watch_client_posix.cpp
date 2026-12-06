module;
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
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };
    }

    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
        if (watch.client && watch.wake_fd >= 0) {
            ScopedFd dup_fd{::fcntl(watch.wake_fd, F_DUPFD_CLOEXEC, 0)};
            if (dup_fd.fd >= 0) {
                int const fl = ::fcntl(dup_fd.fd, F_GETFL, 0);
                if (fl >= 0 && ::fcntl(dup_fd.fd, F_SETFL, fl | O_NONBLOCK) == 0) {
                    auto& ctx = watch.client->executor();
                    corosio::posix_stream_descriptor desc(ctx);
                    if (!desc.assign(dup_fd.fd)) {
                        (void)dup_fd.release();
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
                }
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
