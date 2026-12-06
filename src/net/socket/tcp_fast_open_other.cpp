module net.tcp_fast_open;
import std;
import corosio;

namespace net::tfo_detail {
    auto send_fast_open(std::uintptr_t, corosio::endpoint const&,
                        std::span<std::uint8_t const>) noexcept -> FastOpenSendOutcome {
        return {std::make_error_code(std::errc::operation_not_supported), 0, true};
    }

    auto finish_fast_open(std::uintptr_t) noexcept -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }
}
