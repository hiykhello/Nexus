module;
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module platform.os_fs;
import std;

namespace platform {
    auto stat_file(std::string_view path, bool follow_links) noexcept -> OsFileStat {
        OsFileStat out{};
        if (path.empty() || path.find('\0') != std::string_view::npos) return out;
        std::string path_str;
        try { path_str.assign(path); } catch (...) { return out; }
        struct stat st{};
        int const rc = follow_links ? ::stat(path_str.c_str(), &st) : ::lstat(path_str.c_str(), &st);
        if (rc != 0) return out;
        out.exists = true;
        out.is_regular = S_ISREG(st.st_mode);
        out.dev = static_cast<std::uint64_t>(st.st_dev);
        out.ino = static_cast<std::uint64_t>(st.st_ino);
        out.size = static_cast<std::uint64_t>(st.st_size);
        out.mtime_sec = static_cast<std::int64_t>(st.st_mtimespec.tv_sec);
        out.mtime_nsec = static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
        out.ctime_sec = static_cast<std::int64_t>(st.st_ctimespec.tv_sec);
        out.ctime_nsec = static_cast<std::int64_t>(st.st_ctimespec.tv_nsec);
        return out;
    }

    auto sync_native_handle(std::uintptr_t handle) noexcept -> int {
        int fd = static_cast<int>(handle);
        if (fd < 0) {
            errno = EBADF;
            return -1;
        }
#if defined(F_FULLFSYNC)
        if (::fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
        int result;
        do { result = ::fsync(fd); } while (result < 0 && errno == EINTR);
        return result;
    }
}
