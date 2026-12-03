// Generic POSIX event-driven PktWaiter using self-pipe and duped Corosio descriptors.
module;
#include <fcntl.h>
#include <unistd.h>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    namespace {
        using WaitTask = capy::task<capy::results<>>;

        auto set_cloexec_nonblock(int fd) noexcept -> bool {
            int fl = ::fcntl(fd, F_GETFD);
            if (fl < 0 || ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC) != 0) return false;
            int status = ::fcntl(fd, F_GETFL);
            return status >= 0 && ::fcntl(fd, F_SETFL, status | O_NONBLOCK) == 0;
        }

        auto dup_cloexec(int fd) noexcept -> int {
            if (fd < 0) return -1;
        int d = -1;
#ifdef F_DUPFD_CLOEXEC
        d = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (d >= 0) return d;
#endif
        d = ::dup(fd);
            if (d < 0) return -1;
            int fl = ::fcntl(d, F_GETFD);
            if (fl < 0 || ::fcntl(d, F_SETFD, fl | FD_CLOEXEC) != 0) { ::close(d); return -1; }
            return d;
        }
    }

    struct PktWaiter::Impl {
        std::mutex wake_mu_;
        int wake_rd_ = -1, wake_wr_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::uint64_t watched_tun_gen_{0};
        std::optional<io::posix_stream_descriptor> wake_desc_;
        std::array<std::optional<io::posix_stream_descriptor>, 2> fd_desc_;
        std::atomic_bool closed_{false};

        auto init(io::io_context& ctx) noexcept -> void {
            std::lock_guard lk(wake_mu_);
            if (wake_desc_ || closed_.load(std::memory_order_acquire)) return;
            int pfds[2]{-1, -1};
            if (::pipe(pfds) != 0) return;
            if (!set_cloexec_nonblock(pfds[0]) || !set_cloexec_nonblock(pfds[1])) {
                ::close(pfds[0]); ::close(pfds[1]); return;
            }
            wake_rd_ = pfds[0]; wake_wr_ = pfds[1];
            wake_desc_.emplace(ctx);
            if (wake_desc_->assign(wake_rd_)) {
                wake_desc_.reset(); ::close(wake_rd_); ::close(wake_wr_);
                wake_rd_ = wake_wr_ = -1;
            } else {
                wake_rd_ = -1; // Owned by wake_desc_ now.
            }
        }
        auto sync_fd(io::io_context& ctx, std::size_t idx, int fd, bool force_reset = false) noexcept -> void {
            if (!force_reset && fd == watched_[idx]) return;
            if (fd_desc_[idx]) { fd_desc_[idx]->close(); fd_desc_[idx].reset(); }
            watched_[idx] = -1;
            if (fd < 0) return;
            int dup_fd = dup_cloexec(fd);
            if (dup_fd < 0) return;
            fd_desc_[idx].emplace(ctx);
            if (fd_desc_[idx]->assign(dup_fd)) {
                fd_desc_[idx].reset(); ::close(dup_fd); return;
            }
            watched_[idx] = fd;
        }
        auto drain_wake() noexcept -> void {
            if (!wake_desc_) return;
            int fd = wake_desc_->native_handle();
            if (fd < 0) return;
            char buf[64];
            while (::read(fd, buf, sizeof(buf)) > 0) {}
        }
        auto notify() noexcept -> void {
            std::lock_guard lk(wake_mu_);
            if (wake_wr_ >= 0) { char b = 1; (void)::write(wake_wr_, &b, 1); }
        }
        auto wait(io::io_context& ctx, std::array<int, 2> fds,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool> {
            init(ctx);
            if (closed_.load(std::memory_order_acquire)) co_return false;
            if (!wake_desc_) {
                auto [ec] = co_await io::delay(std::chrono::milliseconds(5));
                co_return !ec && !closed_.load(std::memory_order_acquire);
            }
            bool const reset_tun = tun_gen != watched_tun_gen_;
            watched_tun_gen_ = tun_gen;
            sync_fd(ctx, 0, fds[0], false);
            sync_fd(ctx, 1, fds[1], reset_tun);
            auto wait_desc = [](io::posix_stream_descriptor& d) -> WaitTask {
                auto [ec] = co_await d.wait(io::wait_type::read);
                co_return capy::results<>{ec};
            };
            auto wait_until = [](std::chrono::steady_clock::time_point dl) -> WaitTask {
                auto [ec] = co_await io::delay(dl);
                co_return capy::results<>{ec};
            };
            std::vector<WaitTask> waits;
            waits.reserve(4);
            waits.push_back(wait_desc(*wake_desc_));
            if (fd_desc_[0]) waits.push_back(wait_desc(*fd_desc_[0]));
            if (fd_desc_[1]) waits.push_back(wait_desc(*fd_desc_[1]));
            waits.push_back(wait_until(until));
            (void)co_await capy::when_any(std::move(waits));
            drain_wake();
            co_return !closed_.load(std::memory_order_acquire);
        }
        auto cancel() noexcept -> void {
            closed_.store(true, std::memory_order_release);
            notify();
        }
        auto close() noexcept -> void {
            closed_.store(true, std::memory_order_release);
            {
                std::lock_guard lk(wake_mu_);
                if (wake_desc_) { wake_desc_->close(); wake_desc_.reset(); }
                if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
                if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
            }
            for (std::size_t i = 0; i < 2; ++i) {
                if (fd_desc_[i]) { fd_desc_[i]->close(); fd_desc_[i].reset(); }
                watched_[i] = -1;
            }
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
