module;
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module platform.os_fs;
import std;

namespace platform {
    auto is_absolute_path(std::string_view path) noexcept -> bool {
        return !path.empty() && path.find('\0') == std::string_view::npos && path.front() == '/';
    }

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
#if defined(__APPLE__)
        out.mtime_sec = static_cast<std::int64_t>(st.st_mtimespec.tv_sec);
        out.mtime_nsec = static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
        out.ctime_sec = static_cast<std::int64_t>(st.st_ctimespec.tv_sec);
        out.ctime_nsec = static_cast<std::int64_t>(st.st_ctimespec.tv_nsec);
#else
        out.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec);
        out.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
        out.ctime_sec = static_cast<std::int64_t>(st.st_ctim.tv_sec);
        out.ctime_nsec = static_cast<std::int64_t>(st.st_ctim.tv_nsec);
#endif
        return out;
    }

    auto ignore_sigpipe() noexcept -> bool {
#ifdef SIGPIPE
        return std::signal(SIGPIPE, SIG_IGN) != SIG_ERR;
#else
        return true;
#endif
    }

    auto write_fd_signal_safe(int fd, std::uint8_t byte) noexcept -> void {
        int const saved_errno = errno;
        if (fd >= 0) (void)::write(fd, &byte, 1);
        errno = saved_errno;
    }

    ProcessStopEvent::ProcessStopEvent() noexcept = default;
    ProcessStopEvent::~ProcessStopEvent() = default;
    auto ProcessStopEvent::signaled() const noexcept -> bool { return false; }

    auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) return std::unexpected("cannot create directory: " + ec.message());
        int const dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0) return std::unexpected("cannot open directory safely: " + dir.string());
        struct stat st{};
        bool const ok = ::fstat(dfd, &st) == 0 && S_ISDIR(st.st_mode) &&
            st.st_uid == ::geteuid() && ::fchmod(dfd, 0700) == 0;
        ::close(dfd);
        if (!ok) return std::unexpected("unsafe directory ownership or permissions: " + dir.string());
        return {};
    }

    auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent, bool set_windows_owner_perms) -> std::expected<void, std::string> {
        (void)set_windows_owner_perms;
        static std::atomic<std::uint64_t> seq{0};
        std::error_code ec;
        auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::current_path(ec);
        if (ec || parent.empty()) return std::unexpected("invalid file path: " + path.string());
        bool created = false;
        if (canonicalize_parent) {
            created = std::filesystem::create_directories(parent, ec);
            if (ec) return std::unexpected("cannot create output directory: " + ec.message());
            parent = std::filesystem::weakly_canonical(parent, ec);
            if (ec) return std::unexpected("cannot canonicalize output directory: " + ec.message());
        }
        auto const base = path.filename().string();
        if (base.empty() || base == "." || base == "..") return std::unexpected("invalid file path: " + path.string());
        int const dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0) return std::unexpected("cannot open parent directory: " + parent.string());
        struct DirFd { int fd; ~DirFd() { if (fd >= 0) ::close(fd); } } d{dfd};
        struct stat dst{};
        if (::fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != ::geteuid())
            return std::unexpected("unsafe parent directory: " + parent.string());
        if (canonicalize_parent && created && (::fchmod(dfd, 0700) != 0 || ::fstat(dfd, &dst) != 0))
            return std::unexpected("cannot secure parent directory permissions: " + parent.string());
        if ((dst.st_mode & (S_IWGRP | S_IWOTH)) != 0)
            return std::unexpected("unsafe parent directory: " + parent.string());
        auto const tmp = std::format(".{}.tmp.{}.{}", base, ::getpid(), seq.fetch_add(1, std::memory_order_relaxed));
        int const fd = ::openat(dfd, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return std::unexpected("cannot create file: " + path.string());
        auto drop = [&] { ::close(fd); (void)::unlinkat(dfd, tmp.c_str(), 0); };
        if (::fchmod(fd, 0600) != 0) { drop(); return std::unexpected("cannot chmod file: " + path.string()); }
        for (std::size_t off = 0; off < data.size();) {
            auto const n = ::write(fd, data.data() + off, data.size() - off);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                drop();
                return std::unexpected("failed writing file: " + path.string());
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0 || ::renameat(dfd, tmp.c_str(), dfd, base.c_str()) != 0) {
            (void)::unlinkat(dfd, tmp.c_str(), 0);
            return std::unexpected("failed installing file: " + path.string());
        }
        return {};
    }

    auto sync_native_handle(std::uintptr_t handle) noexcept -> int {
        int fd = static_cast<int>(handle);
        if (fd < 0) {
            errno = EBADF;
            return -1;
        }
#if defined(__APPLE__) && defined(F_FULLFSYNC)
        if (::fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
        int result;
        do { result = ::fsync(fd); } while (result < 0 && errno == EINTR);
        return result;
    }

    auto atomic_replace_path(std::filesystem::path const& source,
        std::filesystem::path const& destination) -> std::error_code {
        if (source.empty() || destination.empty()) return std::make_error_code(std::errc::invalid_argument);
        if (::rename(source.c_str(), destination.c_str()) == 0) return {};
        return {errno, std::generic_category()};
    }

    auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept
        -> std::expected<bool, std::error_code> {
        if (path.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        struct stat info{};
        if (::lstat(path.c_str(), &info) == 0) return S_ISLNK(info.st_mode);
        if (errno == ENOENT) return false;
        return std::unexpected(std::error_code{errno, std::generic_category()});
    }
}
