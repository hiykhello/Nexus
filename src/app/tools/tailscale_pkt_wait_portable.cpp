// Portable async_event-backed PktWaiter for macOS/Windows Tailscale endpoints.
module;
#include <boost/capy/ex/async_event.hpp>

module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    struct PktWaiter::Impl {
        capy::async_event ev_;
        std::atomic_bool closed_{false};

        auto notify() noexcept -> void { ev_.set(); }
        auto wait(io::io_context&, std::array<int, 2>,
                  std::chrono::steady_clock::time_point until) -> capy::task<bool> {
            if (closed_.load(std::memory_order_acquire)) co_return false;
            ev_.clear();
            auto const cap = std::min(until, std::chrono::steady_clock::now() + std::chrono::milliseconds(5));
            (void)co_await io::timeout(ev_.wait(), cap);
            co_return !closed_.load(std::memory_order_acquire);
        }
        auto cancel() noexcept -> void { closed_.store(true, std::memory_order_release); ev_.set(); }
        auto close() noexcept -> void { cancel(); }
    };

    PktWaiter::PktWaiter() : impl_(std::make_unique<Impl>()) {}
    PktWaiter::~PktWaiter() { close(); }
    auto PktWaiter::init(io::io_context&) noexcept -> void {}
    auto PktWaiter::notify() noexcept -> void { impl_->notify(); }
    auto PktWaiter::wait(io::io_context& ctx, std::array<int, 2> fds,
                         std::chrono::steady_clock::time_point until) -> capy::task<bool> {
        return impl_->wait(ctx, fds, until);
    }
    auto PktWaiter::cancel() noexcept -> void { impl_->cancel(); }
    auto PktWaiter::close() noexcept -> void { if (impl_) impl_->close(); }
}
