module;
#if (!defined(__x86_64__) && !defined(__aarch64__)) || !defined(__LP64__)
#error "The stream peer boundary is verified for Linux x86-64 / aarch64 LP64 only"
#endif
#include <poll.h>

module platform.stream_peer;

namespace platform {
    auto stream_peer_closed(int fd) noexcept -> bool {
        if (fd < 0) return false;
        using namespace stream_peer_abi;
        Descriptor descriptor{fd, read_hangup, 0};
        static_assert(sizeof(Descriptor) == sizeof(::pollfd));
        return ::poll(reinterpret_cast<::pollfd*>(&descriptor), 1, 0) > 0 &&
            (descriptor.revents & (read_hangup | hangup | error | invalid));
    }
}
