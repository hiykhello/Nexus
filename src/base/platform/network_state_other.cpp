module platform.network_state;
import std;

namespace platform::network {
    auto Monitor::started() const noexcept -> bool { return false; }
    auto Monitor::start(Clock::time_point) -> std::expected<void, MonitorFailure> {
        return fail_monitor(MonitorError::unsupported);
    }
    auto Monitor::poll(Clock::time_point) -> std::expected<bool, MonitorFailure> {
        return fail_monitor(MonitorError::unsupported);
    }
    auto Monitor::refresh(Clock::time_point) -> std::expected<void, MonitorFailure> {
        return fail_monitor(MonitorError::unsupported);
    }
    auto Monitor::stop() noexcept -> void { invalidate(); }
}
