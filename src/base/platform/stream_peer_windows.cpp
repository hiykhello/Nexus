module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module platform.stream_peer;

namespace platform {
    auto stream_peer_closed(int fd) noexcept -> bool {
        if (fd < 0) return false;
        WSAPOLLFD descriptor{static_cast<SOCKET>(fd), 0, 0};
        return ::WSAPoll(&descriptor, 1, 0) > 0 && (descriptor.revents & (POLLHUP | POLLERR | POLLNVAL));
    }
}
