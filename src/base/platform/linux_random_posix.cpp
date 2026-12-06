module;
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

module platform.linux_random;
import std;

namespace platform {
    auto secure_random(std::span<std::byte> bytes) noexcept -> std::expected<void, std::error_code> {
        if (bytes.empty()) return {};
        int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return std::unexpected(std::error_code(errno, std::generic_category()));
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            auto count = ::read(fd, bytes.data() + offset, bytes.size() - offset);
            if (count < 0) {
                if (errno == EINTR) continue;
                auto err = errno;
                ::close(fd);
                return std::unexpected(std::error_code(err, std::generic_category()));
            }
            if (!count) {
                ::close(fd);
                return std::unexpected(std::make_error_code(std::errc::io_error));
            }
            offset += static_cast<std::size_t>(count);
        }
        ::close(fd);
        return {};
    }
}
