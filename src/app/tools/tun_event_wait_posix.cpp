module;
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/epoll.h>
#endif
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.tun_event_wait;
import std;
import capy;
import containers.flat_hash_map;
import corosio;

namespace cli::tun_enabled {
    struct TunEventWait::Impl {
        struct Watcher {
            std::optional<corosio::posix_stream_descriptor> desc;
            bool in_flight = false;
        };
        struct SharedState {
            corosio::io_context* io = nullptr;
            std::atomic_bool stopped{false};
            std::atomic_bool uring_stopped{false};
            std::atomic_bool wake_pipe_ready{false};
            std::array<Watcher, 4> watchers{};
        };

        std::shared_ptr<SharedState> state_;
        corosio::io_context* io_ = nullptr;
        int wake_rd_ = -1, wake_wr_ = -1;
        int tun_dup_ = -1;
        int uring_dup_ = -1;
        mutable std::mutex wake_mu_;
        mutable std::atomic_bool wake_written_{false};
#if defined(__linux__)
        int udp_ep_ = -1;
        containers::FlatHashMap<int, UdpWatchKey> udp_map_;
#endif

        static auto wait_once(std::shared_ptr<SharedState> st, std::size_t idx) -> capy::task<> {
            auto& w = st->watchers[idx];
            if (w.desc) (void)co_await w.desc->wait(corosio::wait_type::read);
            if (!st->stopped.load(std::memory_order_acquire) &&
                !(idx == 3 && st->uring_stopped.load(std::memory_order_acquire))) {
                if (idx == 0) st->wake_pipe_ready.store(true, std::memory_order_release);
                if (st->io) st->io->stop();
            }
        }

        auto init_watcher(std::size_t idx, int raw_fd) -> bool {
            if (!state_ || raw_fd < 0 || !io_) return false;
            auto& w = state_->watchers[idx];
            w.desc.emplace(*io_);
            if (w.desc->assign(raw_fd)) { w.desc.reset(); return false; }
            return true;
        }

        auto arm_one(std::size_t idx) -> void {
            if (!state_ || state_->stopped.load(std::memory_order_acquire) || !io_) return;
            if (idx == 3 && state_->uring_stopped.load(std::memory_order_acquire)) return;
            auto& w = state_->watchers[idx];
            if (!w.desc || w.in_flight) return;
            w.in_flight = true;
            auto st = state_;
            auto finish = [st, idx]() noexcept {
                st->watchers[idx].in_flight = false;
                if (st->stopped.load(std::memory_order_acquire) ||
                    (idx == 3 && st->uring_stopped.load(std::memory_order_acquire)))
                    st->watchers[idx].desc.reset();
            };
            try {
                capy::run_async(io_->get_executor(),
                    [finish]() noexcept { finish(); },
                    [finish](std::exception_ptr) noexcept { finish(); })(wait_once(st, idx));
            } catch (...) { w.in_flight = false; }
        }
    };

    TunEventWait::TunEventWait() noexcept = default;
    TunEventWait::~TunEventWait() { stop(); }

    auto TunEventWait::start(corosio::io_context& io, int tun_fd, int uring_fd) -> void {
        if (!impl_) impl_ = std::make_unique<Impl>();
        if (impl_->state_ || impl_->io_) stop();
        impl_->io_ = &io;
        impl_->state_ = std::make_shared<Impl::SharedState>();
        impl_->state_->io = &io;
        int pfds[2]{-1, -1};
#if defined(__linux__)
        if (::pipe2(pfds, O_NONBLOCK | O_CLOEXEC) == 0) {
#else
        if (::pipe(pfds) == 0) {
            for (int fd : pfds) {
                (void)::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
                (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
            }
#endif
            if (impl_->init_watcher(0, pfds[0])) {
                impl_->wake_rd_ = pfds[0];
                std::lock_guard lock(impl_->wake_mu_);
                impl_->wake_wr_ = pfds[1];
            } else {
                ::close(pfds[0]);
                ::close(pfds[1]);
            }
        }
        if (tun_fd >= 0) {
            int const dup_fd = ::fcntl(tun_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                if (impl_->init_watcher(1, dup_fd)) impl_->tun_dup_ = dup_fd;
                else ::close(dup_fd);
            }
        }
#if defined(__linux__)
        impl_->udp_ep_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (impl_->udp_ep_ >= 0 && !impl_->init_watcher(2, impl_->udp_ep_)) {
            ::close(impl_->udp_ep_);
            impl_->udp_ep_ = -1;
        }
        if (uring_fd >= 0) {
            int const dup_fd = ::fcntl(uring_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                if (impl_->init_watcher(3, dup_fd)) impl_->uring_dup_ = dup_fd;
                else ::close(dup_fd);
            }
        }
#else
        (void)uring_fd;
#endif
    }

    auto TunEventWait::stop_uring() noexcept -> void {
        if (!impl_ || !impl_->state_ || impl_->uring_dup_ < 0) return;
        impl_->state_->uring_stopped.store(true, std::memory_order_release);
        auto& w = impl_->state_->watchers[3];
        if (w.desc) {
            w.desc->close();
            if (!w.in_flight) w.desc.reset();
        }
        impl_->uring_dup_ = -1;
    }

    auto TunEventWait::notify_async() const noexcept -> void {
        if (!impl_) return;
        std::lock_guard lock(impl_->wake_mu_);
        if (impl_->wake_wr_ >= 0) {
            impl_->wake_written_.store(true, std::memory_order_release);
            char b = 1;
            (void)::write(impl_->wake_wr_, &b, 1);
        }
    }

    auto TunEventWait::wake_local() noexcept -> void {
        if (impl_ && impl_->state_ && !impl_->state_->stopped.load(std::memory_order_acquire) && impl_->io_)
            impl_->io_->stop();
    }

    auto TunEventWait::drain_wake() noexcept -> void {
        if (!impl_) return;
        bool const dirty = (impl_->state_ && impl_->state_->wake_pipe_ready.exchange(false, std::memory_order_acq_rel)) |
            impl_->wake_written_.exchange(false, std::memory_order_acq_rel);
        if (impl_->wake_rd_ < 0 || !dirty) return;
        std::array<char, 64> junk;
        while (::read(impl_->wake_rd_, junk.data(), junk.size()) > 0) {}
    }

    auto TunEventWait::arm() -> void {
        if (!impl_ || !impl_->state_) return;
        for (std::size_t i = 0; i < impl_->state_->watchers.size(); ++i) impl_->arm_one(i);
    }

    auto TunEventWait::has_udp_epoll() const noexcept -> bool {
#if defined(__linux__)
        return impl_ && impl_->udp_ep_ >= 0;
#else
        return false;
#endif
    }

    auto TunEventWait::watch_udp(std::array<int, 2> fds, UdpWatchKey key) -> void {
#if defined(__linux__)
        if (!impl_ || impl_->udp_ep_ < 0) return;
        for (int fd : fds) {
            if (fd < 0 || impl_->udp_map_.contains(fd)) continue;
            epoll_event ev{.events = EPOLLIN, .data = {.fd = fd}};
            if (::epoll_ctl(impl_->udp_ep_, EPOLL_CTL_ADD, fd, &ev) == 0)
                impl_->udp_map_.emplace(fd, key);
        }
#else
        (void)fds; (void)key;
#endif
    }

    auto TunEventWait::unwatch_udp(std::array<int, 2> fds) noexcept -> void {
#if defined(__linux__)
        if (!impl_ || impl_->udp_ep_ < 0) return;
        for (int fd : fds) {
            if (fd < 0) continue;
            if (impl_->udp_map_.erase(fd)) (void)::epoll_ctl(impl_->udp_ep_, EPOLL_CTL_DEL, fd, nullptr);
        }
#else
        (void)fds;
#endif
    }

    auto TunEventWait::drain_ready_udp_batch(std::span<UdpWatchKey> out) -> std::size_t {
#if defined(__linux__)
        if (!impl_ || impl_->udp_ep_ < 0 || impl_->udp_map_.empty() || out.empty()) return 0;
        std::array<epoll_event, 64> evs;
        int const cap = static_cast<int>(std::min(out.size(), evs.size()));
        int const n = ::epoll_wait(impl_->udp_ep_, evs.data(), cap, 0);
        if (n <= 0) return 0;
        std::size_t count = 0;
        for (int i = 0; i < n; ++i) {
            if (auto it = impl_->udp_map_.find(evs[i].data.fd); it != impl_->udp_map_.end())
                out[count++] = it->second;
        }
        return count;
#else
        (void)out;
        return 0;
#endif
    }

    auto TunEventWait::stop() noexcept -> void {
        if (!impl_) return;
        auto st = std::move(impl_->state_);
        if (st) st->stopped.store(true, std::memory_order_release);
        {
            std::lock_guard lock(impl_->wake_mu_);
            if (impl_->wake_wr_ >= 0) {
                impl_->wake_written_.store(true, std::memory_order_release);
                char b = 1;
                (void)::write(impl_->wake_wr_, &b, 1);
                ::close(impl_->wake_wr_);
                impl_->wake_wr_ = -1;
            }
        }
        if (st) {
            for (auto& w : st->watchers) if (w.desc) w.desc->close();
            if (impl_->io_) {
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
                while (std::ranges::any_of(st->watchers, [](auto const& w) { return w.in_flight; }) &&
                       std::chrono::steady_clock::now() < deadline) {
                    impl_->io_->restart();
                    if (!impl_->io_->poll()) (void)impl_->io_->run_for(std::chrono::milliseconds(5));
                }
            }
            for (auto& w : st->watchers) {
                if (!w.in_flight) w.desc.reset();
            }
            st->io = nullptr;
        } else {
            if (impl_->wake_rd_ >= 0) ::close(impl_->wake_rd_);
            if (impl_->tun_dup_ >= 0) ::close(impl_->tun_dup_);
            if (impl_->uring_dup_ >= 0) ::close(impl_->uring_dup_);
#if defined(__linux__)
            if (impl_->udp_ep_ >= 0) ::close(impl_->udp_ep_);
#endif
        }
        impl_->wake_rd_ = -1;
        impl_->wake_written_.store(false, std::memory_order_relaxed);
        impl_->tun_dup_ = -1;
        impl_->uring_dup_ = -1;
#if defined(__linux__)
        impl_->udp_map_.clear();
        impl_->udp_ep_ = -1;
#endif
        impl_->io_ = nullptr;
    }
}
