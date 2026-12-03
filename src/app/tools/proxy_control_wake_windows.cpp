module cli.proxy_control_wake;
import std;
import cli.proxy_run_state;
import corosio;

namespace cli::run_detail {
    struct ControlEventBridge::Impl {};

    ControlEventBridge::ControlEventBridge() noexcept = default;
    ControlEventBridge::~ControlEventBridge() = default;

    auto ControlEventBridge::attach(corosio::io_context*, int, int) noexcept -> void {}
    auto ControlEventBridge::has_events() const noexcept -> bool { return false; }
    auto ControlEventBridge::arm() -> void {}
    auto ControlEventBridge::drain_wake_pipe() noexcept -> void {}
    auto ControlEventBridge::wait_idle(std::chrono::milliseconds wait) noexcept -> void { wait_proxy_wakeup(wait); }
    auto ControlEventBridge::detach() noexcept -> void {}
}
