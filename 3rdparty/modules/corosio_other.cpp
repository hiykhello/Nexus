module;
#include <string_view>
#include <system_error>

module corosio;

namespace corosio {
    auto set_listener_address_reuse(tcp_acceptor& acc) noexcept -> std::error_code {
        return acc.set_option(socket_option::reuse_address(true));
    }

    auto should_use_uring() noexcept -> bool {
        return false;
    }

    auto runtime_backend_name() noexcept -> std::string_view {
        return "unknown";
    }
}
