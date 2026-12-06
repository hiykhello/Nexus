module;
#include <poll.h>

module platform.stream_peer;

namespace platform {
    auto stream_peer_closed(int fd) noexcept -> bool {
        if (fd < 0) return false;
        short events = 0;
        short mask = POLLHUP | POLLERR | POLLNVAL;
#ifdef POLLRDHUP
        events = POLLRDHUP;
        mask |= POLLRDHUP;
#endif
        ::pollfd descriptor{fd, events, 0};
        return ::poll(&descriptor, 1, 0) > 0 && (descriptor.revents & mask);
    }
}
