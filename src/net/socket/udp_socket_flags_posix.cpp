module;
#include <sys/socket.h>

module net.udp_socket;
import std;

namespace net::udp_socket_detail {
    auto peek_flags() noexcept -> int { return MSG_PEEK; }
    auto receive_flags() noexcept -> int { return 0; }
    auto consume_raw(int fd) noexcept -> std::ptrdiff_t {
        std::array<std::uint8_t, 65536> discard;
        return ::recvfrom(fd, discard.data(), discard.size(), 0, nullptr, nullptr);
    }
}
