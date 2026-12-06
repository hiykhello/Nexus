module cli.proxy_control_wake;
import std;
import cli.proxy_run_state;

namespace cli::run_detail {
    auto ControlEventBridge::wait_idle(std::chrono::milliseconds wait) noexcept -> void {
        wait_proxy_wakeup(wait);
    }
}
