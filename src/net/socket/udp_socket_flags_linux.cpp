module;
#include <sys/socket.h>

module net.udp_socket;
import std;

namespace net::udp_socket_detail {
    auto peek_flags() noexcept -> int { return MSG_TRUNC | MSG_PEEK; }
    auto receive_flags() noexcept -> int { return MSG_TRUNC; }
    auto consume_raw(int fd) noexcept -> std::ptrdiff_t {
        return ::recvfrom(fd, nullptr, 0, MSG_TRUNC, nullptr, nullptr);
    }
}
