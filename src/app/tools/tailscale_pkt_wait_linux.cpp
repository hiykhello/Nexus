// Linux epoll-backed PktWaiter for zero-sleep Tailscale UDP + TUN/wake multiplexing.
module;
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>

module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    struct PktWaiter::Impl {
        std::mutex wake_mu_;
        int ep_ = -1, wake_rd_ = -1, wake_wr_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::uint64_t watched_tun_gen_{0};
        std::atomic_bool closed_{false};
        std::optional<io::posix_stream_descriptor> desc_;

        auto init(io::io_context& ctx) noexcept -> void {
            std::lock_guard lk(wake_mu_);
            if (ep_ >= 0) return;
            ep_ = ::epoll_create1(EPOLL_CLOEXEC);
            int pfds[2]{-1, -1};
            if (ep_ >= 0 && ::pipe2(pfds, O_NONBLOCK | O_CLOEXEC) == 0) {
                wake_rd_ = pfds[0]; wake_wr_ = pfds[1];
                epoll_event ev{.events = EPOLLIN, .data = {.fd = wake_rd_}};
                if (::epoll_ctl(ep_, EPOLL_CTL_ADD, wake_rd_, &ev) != 0) {
                    ::close(wake_rd_); ::close(wake_wr_); wake_rd_ = wake_wr_ = -1;
                }
            }
            if (ep_ >= 0) {
                desc_.emplace(ctx);
                if (desc_->assign(ep_)) { desc_.reset(); ::close(ep_); ep_ = -1; }
            }
        }
        auto notify() noexcept -> void {
            std::lock_guard lk(wake_mu_);
            if (wake_wr_ >= 0) { char b = 1; (void)::write(wake_wr_, &b, 1); }
        }
        auto wait(io::io_context& ctx, std::array<int, 2> fds,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool> {
            init(ctx);
            if (closed_.load(std::memory_order_acquire)) co_return false;
            if (!desc_) { auto [e] = co_await io::delay(std::chrono::milliseconds(5)); co_return !e && !closed_.load(std::memory_order_acquire); }
            bool const reset_tun = tun_gen != watched_tun_gen_;
            watched_tun_gen_ = tun_gen;
            for (std::size_t i = 0; i < 2; ++i) {
                if (fds[i] != watched_[i] || (i == 1 && reset_tun)) {
                    if (watched_[i] >= 0) (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, watched_[i], nullptr);
                    watched_[i] = -1;
                    if (fds[i] >= 0) {
                        epoll_event ev{.events = EPOLLIN, .data = {.fd = fds[i]}};
                        if (::epoll_ctl(ep_, EPOLL_CTL_ADD, fds[i], &ev) == 0) watched_[i] = fds[i];
                    }
                }
            }
            (void)co_await io::timeout(desc_->wait(io::wait_type::read), until);
            if (wake_rd_ >= 0) { char buf[64]; while (::read(wake_rd_, buf, sizeof(buf)) > 0) {} }
            co_return !closed_.load(std::memory_order_acquire);
        }
        auto cancel() noexcept -> void {
            closed_.store(true, std::memory_order_release);
            notify();
        }
        auto close() noexcept -> void {
            closed_.store(true, std::memory_order_release);
            std::lock_guard lk(wake_mu_);
            if (desc_) { desc_->close(); desc_.reset(); }
            if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
            if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
            ep_ = -1;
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
