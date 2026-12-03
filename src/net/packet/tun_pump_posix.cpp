module packet.tun_pump;
import std;

namespace packet::tun_pump_detail {
    auto is_retryable_system_error(std::error_code const& value) noexcept -> bool {
        return value == std::errc::resource_unavailable_try_again ||
            value == std::errc::operation_would_block ||
            value == std::errc::interrupted ||
            value == std::errc::no_buffer_space ||
            value == std::errc::not_enough_memory;
    }
}
