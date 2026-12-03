module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module packet.tun_pump;
import std;

namespace packet::tun_pump_detail {
    auto is_retryable_system_error(std::error_code const& value) noexcept -> bool {
        if (value == std::errc::resource_unavailable_try_again ||
            value == std::errc::operation_would_block ||
            value == std::errc::interrupted ||
            value == std::errc::no_buffer_space ||
            value == std::errc::not_enough_memory)
            return true;
        // WintunAllocateSendPacket reports ERROR_BUFFER_OVERFLOW (111) when the send ring is full.
        return value.category() == std::system_category() && value.value() == ERROR_BUFFER_OVERFLOW;
    }
}
