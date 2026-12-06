module;
#include <unistd.h>

module platform.unique_fd;

namespace platform {
    auto UniqueFd::close_raw(int fd) noexcept -> int {
        return ::close(fd);
    }
}
