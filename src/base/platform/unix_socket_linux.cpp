module;
#include <sys/socket.h>

module platform.unix_socket;
import std;

namespace platform::unix_stream::detail {
    auto bind_abstract(int descriptor, Address const& endpoint) noexcept -> std::error_code {
        if (::bind(descriptor, reinterpret_cast<::sockaddr const*>(&endpoint.value), endpoint.size) < 0) return error();
        return {};
    }

    auto anchor_path(int dir_fd, std::string_view name, Address const&) -> std::optional<Address> {
        return address(std::format("/proc/self/fd/{}/{}", dir_fd, name));
    }

    auto open_probe_socket() noexcept -> Fd {
        return Fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    }

    auto stage_path(int sub_fd, std::string_view, std::string_view) -> std::optional<Address> {
        return address(std::format("/proc/self/fd/{}/s", sub_fd));
    }
}
