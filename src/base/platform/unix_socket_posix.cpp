module;
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

module platform.unix_socket;
import std;

namespace platform::unix_stream {
    auto ListenerPath::close() noexcept -> void {
        if (!std::exchange(owned, false)) return;
        struct stat current{};
        if (::fstatat(directory.get(), name.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_dev == bound.st_dev && current.st_ino == bound.st_ino)
            (void)::unlinkat(directory.get(), name.c_str(), 0);
    }

    ListenerPath::~ListenerPath() { close(); }

    auto ListenerPath::bind(int descriptor, std::string_view path) -> std::error_code {
        auto endpoint = address(path);
        if (!endpoint) return std::make_error_code(std::errc::invalid_argument);
        if (path.front() == '@') return detail::bind_abstract(descriptor, *endpoint);
        auto delimiter = path.rfind('/');
        name = path.substr(delimiter + 1);
        auto parent = std::string(path.substr(0, std::max(delimiter, std::size_t{1})));
        if (name.empty() || name == "." || name == "..") return std::make_error_code(std::errc::invalid_argument);
        directory.reset(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (!directory) return error();
        struct stat info{};
        if (::fstat(directory.get(), &info) < 0) return error();
        if (info.st_uid != ::geteuid() || (info.st_mode & (S_IWGRP | S_IWOTH)))
            return std::make_error_code(std::errc::permission_denied);
        if (::flock(directory.get(), LOCK_EX | LOCK_NB) < 0) return error();
        auto anchored = detail::anchor_path(directory.get(), name, *endpoint);
        if (!anchored) return std::make_error_code(std::errc::filename_too_long);
        struct stat existing{};
        if (::fstatat(directory.get(), name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISSOCK(existing.st_mode) || existing.st_uid != ::geteuid())
                return std::make_error_code(std::errc::address_in_use);
            Fd probe = detail::open_probe_socket();
            if (!probe) return error();
            if (::connect(probe.get(), reinterpret_cast<::sockaddr*>(&anchored->value), anchored->size) == 0 ||
                errno != ECONNREFUSED)
                return std::make_error_code(std::errc::address_in_use);
            struct stat current{};
            if (::fstatat(directory.get(), name.c_str(), &current, AT_SYMLINK_NOFOLLOW) < 0) return error();
            if (current.st_ino != existing.st_ino || current.st_dev != existing.st_dev)
                return std::make_error_code(std::errc::address_in_use);
            if (::unlinkat(directory.get(), name.c_str(), 0) < 0) return error();
        } else if (errno != ENOENT) {
            return error();
        }
        if ((info.st_mode & (S_IRWXG | S_IRWXO)) == 0) {
            if (::bind(descriptor, reinterpret_cast<::sockaddr*>(&anchored->value), anchored->size) < 0) return error();
            if (::fstatat(directory.get(), name.c_str(), &bound, AT_SYMLINK_NOFOLLOW) < 0) return error();
            owned = true;
            if (::fchmodat(directory.get(), name.c_str(), 0600, 0) < 0) return error();
            return {};
        }
        static std::atomic<std::uint64_t> stage_seq{0};
        auto stage_name = std::format(".nxs.{}.{}", ::getpid(), stage_seq.fetch_add(1, std::memory_order_relaxed));
        if (::mkdirat(directory.get(), stage_name.c_str(), 0700) < 0) return error();
        struct StageGuard {
            int dir;
            std::string const& sub;
            int sub_fd = -1;
            bool unlink_sock = false;
            ~StageGuard() {
                if (unlink_sock && sub_fd >= 0) (void)::unlinkat(sub_fd, "s", 0);
                if (sub_fd >= 0) ::close(sub_fd);
                (void)::unlinkat(dir, sub.c_str(), AT_REMOVEDIR);
            }
        } stage{directory.get(), stage_name};
        stage.sub_fd = ::openat(directory.get(), stage_name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (stage.sub_fd < 0) return error();
        if (::fchmod(stage.sub_fd, 0700) < 0) return error();
        auto staged = detail::stage_path(stage.sub_fd, parent, stage_name);
        if (!staged) return std::make_error_code(std::errc::filename_too_long);
        if (::bind(descriptor, reinterpret_cast<::sockaddr*>(&staged->value), staged->size) < 0) return error();
        stage.unlink_sock = true;
        if (::fchmodat(stage.sub_fd, "s", 0600, 0) < 0) return error();
        if (::fstatat(stage.sub_fd, "s", &bound, AT_SYMLINK_NOFOLLOW) < 0) return error();
        if (::renameat(stage.sub_fd, "s", directory.get(), name.c_str()) < 0) return error();
        stage.unlink_sock = false;
        owned = true;
        return {};
    }
}
