module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>

#include <cstddef>
#include <string_view>
#include <system_error>

module corosio;

namespace corosio {
    namespace {
        struct exclusive_address_use {
            int value = 1;
            static constexpr auto level(family) noexcept -> int { return SOL_SOCKET; }
            static constexpr auto name(family) noexcept -> int { return SO_EXCLUSIVEADDRUSE; }
            auto data(family) const noexcept -> void const* { return &value; }
            static constexpr auto size(family) noexcept -> std::size_t { return sizeof(value); }
        };
    }

    auto set_listener_address_reuse(tcp_acceptor& acc) noexcept -> std::error_code {
        return acc.set_option(exclusive_address_use{});
    }

    auto should_use_uring() noexcept -> bool {
        return false;
    }

    auto runtime_backend_name() noexcept -> std::string_view {
        return "iocp";
    }
}
