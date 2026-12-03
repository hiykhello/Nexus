module;
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.proxy_control_wake;
import std;
import capy;
import cli.proxy_run_state;
import corosio;

namespace cli::run_detail {
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };

        auto configure_nonblock_cloexec_pipe(int (&fds)[2]) noexcept -> bool {
#if defined(__linux__)
            return ::pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0;
#else
            if (::pipe(fds) != 0) return false;
            for (int fd : fds) {
                int const fl = ::fcntl(fd, F_GETFL, 0);
                if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 ||
                    ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
                    ::close(fds[0]); ::close(fds[1]);
                    fds[0] = -1; fds[1] = -1;
                    return false;
                }
            }
            return true;
#endif
        }
    }

    struct ControlEventBridge::Impl {
        struct Watcher {
            std::optional<corosio::posix_stream_descriptor> desc;
            bool in_flight = false;
        };
        struct SharedState {
            corosio::io_context* io = nullptr;
            std::atomic_bool detached{false};
            std::array<Watcher, 3> watchers{};
        };

        std::shared_ptr<SharedState> state_;
        corosio::io_context* io_ = nullptr;
        int wake_rd_ = -1, wake_wr_ = -1;
        int uds_fd_ = -1, http_fd_ = -1;

        static auto wait_once(std::shared_ptr<SharedState> st, std::size_t idx) -> capy::task<> {
            auto& w = st->watchers[idx];
            if (w.desc) (void)co_await w.desc->wait(corosio::wait_type::read);
            if (!st->detached.load(std::memory_order_acquire) && st->io) st->io->stop();
        }

        auto arm_one(std::size_t idx, int src_fd) -> void {
            if (src_fd < 0 || !io_ || !state_ || state_->detached.load(std::memory_order_acquire)) return;
            auto& w = state_->watchers[idx];
            if (!w.desc) {
                ScopedFd dup_fd{::fcntl(src_fd, F_DUPFD_CLOEXEC, 0)};
                if (dup_fd.fd < 0) return;
                int const fl = ::fcntl(dup_fd.fd, F_GETFL, 0);
                if (fl < 0 || ::fcntl(dup_fd.fd, F_SETFL, fl | O_NONBLOCK) != 0) return;
                try {
                    w.desc.emplace(*io_);
                    if (w.desc->assign(dup_fd.fd)) { w.desc.reset(); return; }
                    (void)dup_fd.release();
                } catch (...) {
                    w.desc.reset();
                    return;
                }
            }
            if (w.in_flight) return;
            w.in_flight = true;
            auto st = state_;
            auto finish = [st, idx]() noexcept {
                st->watchers[idx].in_flight = false;
                if (st->detached.load(std::memory_order_acquire)) {
                    st->watchers[idx].desc.reset();
                    if (st->io && std::ranges::none_of(st->watchers, [](auto const& x) { return x.in_flight; }))
                        st->io->stop();
                }
            };
            try {
                capy::run_async(io_->get_executor(),
                    [finish]() noexcept { finish(); },
                    [finish](std::exception_ptr) noexcept { finish(); })(wait_once(st, idx));
            } catch (...) { w.in_flight = false; }
        }
    };

    ControlEventBridge::ControlEventBridge() noexcept = default;
    ControlEventBridge::~ControlEventBridge() { detach(); }

    auto ControlEventBridge::attach(corosio::io_context* io, int uds_listen_fd, int http_listen_fd) noexcept -> void {
        try {
            if (!impl_) impl_ = std::make_unique<Impl>();
        } catch (...) {
            return;
        }
        if (impl_->state_ || impl_->wake_rd_ >= 0 || impl_->wake_wr_ >= 0) detach();
        impl_->io_ = io;
        impl_->uds_fd_ = uds_listen_fd;
        impl_->http_fd_ = http_listen_fd;
        try {
            impl_->state_ = std::make_shared<Impl::SharedState>();
            impl_->state_->io = io;
        } catch (...) {
            impl_->state_.reset();
        }
        if (impl_->wake_rd_ < 0) {
            int fds[2]{-1, -1};
            if (configure_nonblock_cloexec_pipe(fds)) {
                std::lock_guard lock(wake_pipe_mutex());
                impl_->wake_rd_ = fds[0];
                impl_->wake_wr_ = fds[1];
                wake_write_fd.store(impl_->wake_wr_, std::memory_order_seq_cst);
            }
        }
    }

    auto ControlEventBridge::has_events() const noexcept -> bool {
        return impl_ && (impl_->wake_rd_ >= 0 || impl_->uds_fd_ >= 0 || impl_->http_fd_ >= 0);
    }

    auto ControlEventBridge::arm() -> void {
        if (!impl_ || !impl_->io_ || !impl_->state_ || impl_->state_->detached.load(std::memory_order_acquire)) return;
        impl_->arm_one(0, impl_->wake_rd_);
        impl_->arm_one(1, impl_->uds_fd_);
        impl_->arm_one(2, impl_->http_fd_);
    }

    auto ControlEventBridge::drain_wake_pipe() noexcept -> void {
        if (!impl_ || impl_->wake_rd_ < 0) return;
        std::array<char, 64> junk{};
        while (::read(impl_->wake_rd_, junk.data(), junk.size()) > 0) {}
    }

    auto ControlEventBridge::wait_idle(std::chrono::milliseconds wait) noexcept -> void {
        if (impl_) {
            std::array<pollfd, 3> pfds{};
            nfds_t n = 0;
            for (int fd : {impl_->wake_rd_, impl_->uds_fd_, impl_->http_fd_})
                if (fd >= 0) pfds[n++] = {fd, POLLIN, 0};
            if (n > 0) {
                int const ms = static_cast<int>(std::clamp<long long>(wait.count(), 0, 500));
                (void)::poll(pfds.data(), n, ms);
                drain_wake_pipe();
                return;
            }
        }
        wait_proxy_wakeup(wait);
    }

    auto ControlEventBridge::detach() noexcept -> void {
        if (!impl_) return;
        auto st = std::move(impl_->state_);
        if (st) st->detached.store(true, std::memory_order_release);
        {
            std::lock_guard lock(wake_pipe_mutex());
            if (impl_->wake_wr_ >= 0) {
                int expected = impl_->wake_wr_;
                (void)wake_write_fd.compare_exchange_strong(expected, -1, std::memory_order_seq_cst);
                while (wake_write_inflight.load(std::memory_order_seq_cst) != 0)
                    std::this_thread::yield();
                char b = 1;
                (void)::write(impl_->wake_wr_, &b, 1);
                ::close(impl_->wake_wr_);
                impl_->wake_wr_ = -1;
            }
        }
        if (st) {
            for (auto& w : st->watchers) if (w.desc) w.desc->close();
            if (impl_->io_) {
                auto any_in_flight = [&] {
                    return std::ranges::any_of(st->watchers, [](auto const& w) { return w.in_flight; });
                };
                impl_->io_->restart();
                (void)impl_->io_->poll();
                if (any_in_flight()) {
                    try {
                        auto timed_out = std::make_shared<std::atomic_bool>(false);
                        std::weak_ptr<Impl::SharedState> weak_st = st;
                        std::stop_source timer_stop;
                        auto guard = [](std::weak_ptr<Impl::SharedState> wst, std::shared_ptr<std::atomic_bool> to) -> capy::task<> {
                            auto [ec] = co_await corosio::delay(std::chrono::milliseconds(200));
                            if (!ec) {
                                to->store(true, std::memory_order_release);
                                if (auto locked = wst.lock(); locked && locked->io) locked->io->stop();
                            }
                        };
                        capy::run_async(impl_->io_->get_executor(), timer_stop.get_token())(guard(weak_st, timed_out));
                        while (any_in_flight() && !timed_out->load(std::memory_order_acquire)) {
                            impl_->io_->restart();
                            if (!impl_->io_->run()) break;
                        }
                        timer_stop.request_stop();
                        impl_->io_->restart();
                        (void)impl_->io_->poll();
                    } catch (...) {}
                }
            }
            for (auto& w : st->watchers) {
                if (!w.in_flight) w.desc.reset();
            }
            st->io = nullptr;
        }
        impl_->io_ = nullptr;
        if (impl_->wake_rd_ >= 0) { ::close(impl_->wake_rd_); impl_->wake_rd_ = -1; }
        impl_->uds_fd_ = -1;
        impl_->http_fd_ = -1;
    }
}
