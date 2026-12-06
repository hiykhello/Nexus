module;
#include <netinet/in.h>
#include <sys/socket.h>

module platform.socket_fast_io;
import std;
import platform.socket_options;

namespace platform {
    namespace {
        [[nodiscard]] auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == kInvalidSocketHandle || handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }
    }

    auto query_original_dst(std::uintptr_t, bool, bool) noexcept -> std::optional<OriginalDestination> {
        return std::nullopt;
    }

    auto disable_udp_fragmentation(std::uintptr_t handle) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0) return false;
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
        int on = 1;
        if (::setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on)) < 0) return false;
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on)) == 0;
#else
        return true;
#endif
    }

    auto try_splice_nonblock(std::uintptr_t, std::uintptr_t, std::size_t) noexcept -> FastIoResult {
        return {FastIoStatus::unsupported, 0, {}};
    }
}
