module;

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

module desktop.paths;

import std;

namespace desktop {
    namespace {
        auto path_to_utf8_ops(std::filesystem::path const& p) -> std::string {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
        }
    }

    auto ensure_desktop_directories(DesktopPaths const& paths) -> std::expected<void, std::string> {
        if (auto v = validate_desktop_paths(paths, false); !v) return v;
        std::error_code ec;
        for (auto const* d : {&paths.bootstrap_config_dir, &paths.config_dir, &paths.data_dir,
                              &paths.cache_dir, &paths.log_dir, &paths.runtime_dir}) {
            if (d->empty()) continue;
            std::filesystem::create_directories(*d, ec);
            if (ec) return std::unexpected("cannot create directory " + path_to_utf8_ops(*d) + ": " + ec.message());
        }
        for (auto sub : {paths.secrets_dir(), paths.state_dir(), paths.data_dir / "runtime"}) {
            std::filesystem::create_directories(sub, ec);
            if (ec) return std::unexpected("cannot create directory " + path_to_utf8_ops(sub) + ": " + ec.message());
        }
#ifndef _WIN32
        auto secure_dir = [](std::filesystem::path const& d, std::string_view label) -> std::expected<void, std::string> {
            struct stat st{};
            if (::lstat(d.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
                return std::unexpected(std::string(label) + " must be a real directory (not a symlink)");
            }
            if (st.st_uid != ::geteuid()) {
                return std::unexpected(std::string(label) + " is not owned by current user");
            }
            if (::chmod(d.c_str(), 0700) != 0) {
                return std::unexpected("failed to set 0700 on " + std::string(label));
            }
            return {};
        };
        if (auto r = secure_dir(paths.secrets_dir(), "secrets_dir"); !r) return r;
        if (auto r = secure_dir(paths.state_dir(), "state_dir"); !r) return r;
        if (auto r = secure_dir(paths.cache_dir, "cache_dir"); !r) return r;
        if (auto r = secure_dir(paths.runtime_dir, "runtime_dir"); !r) return r;
#endif
        return {};
    }

    auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        if (dir.empty()) return std::unexpected("directory path is empty");
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
#ifdef _WIN32
        auto w = dir.wstring();
        auto rc = reinterpret_cast<std::intptr_t>(::ShellExecuteW(nullptr, L"open", w.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
        if (rc <= 32) return std::unexpected("ShellExecuteW failed");
        return {};
#elif defined(__APPLE__)
        pid_t pid = ::fork();
        if (pid < 0) return std::unexpected("fork failed");
        if (pid == 0) {
            pid_t grand = ::fork();
            if (grand == 0) {
                auto s = dir.string();
                char* argv[] = {const_cast<char*>("open"), const_cast<char*>(s.c_str()), nullptr};
                ::execvp("open", argv);
                ::_exit(127);
            }
            ::_exit(0);
        }
        int st = 0;
        while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return {};
#else
        pid_t pid = ::fork();
        if (pid < 0) return std::unexpected("fork failed");
        if (pid == 0) {
            pid_t grand = ::fork();
            if (grand == 0) {
                int devnull = ::open("/dev/null", O_RDWR);
                if (devnull >= 0) {
                    (void)::dup2(devnull, STDIN_FILENO);
                    (void)::dup2(devnull, STDOUT_FILENO);
                    (void)::dup2(devnull, STDERR_FILENO);
                    if (devnull > 2) ::close(devnull);
                }
                auto s = dir.string();
                char* argv[] = {const_cast<char*>("xdg-open"), const_cast<char*>(s.c_str()), nullptr};
                ::execvp("xdg-open", argv);
                ::_exit(127);
            }
            ::_exit(0);
        }
        int st = 0;
        while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return {};
#endif
    }

    auto core_binary_source_label(CoreBinarySource src, bool is_en) noexcept -> std::string_view {
        switch (src) {
        case CoreBinarySource::user_override: return is_en ? "Custom" : "自定义";
        case CoreBinarySource::system_lib: return is_en ? "System" : "系统路径";
        case CoreBinarySource::system_libexec: return is_en ? "System" : "系统路径";
        case CoreBinarySource::bundled_adjacent: return is_en ? "Bundled" : "内置";
        case CoreBinarySource::system_path: return "PATH";
        case CoreBinarySource::missing: return is_en ? "Missing" : "未找到";
        }
        return is_en ? "Missing" : "未找到";
    }

    auto write_private_file_exclusive(std::filesystem::path const& path, std::string_view content) -> bool {
        if (path.empty()) return false;
        std::error_code ec;
        if (!path.parent_path().empty()) {
            bool const created = std::filesystem::create_directories(path.parent_path(), ec);
            if (ec) return false;
#ifndef _WIN32
            if (created) (void)::chmod(path.parent_path().c_str(), 0700);
#else
            (void)created;
#endif
        }
#ifdef _WIN32
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
            return false;
        }
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
        HANDLE h = ::CreateFileW(
            path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        ::LocalFree(sd);
        if (h == INVALID_HANDLE_VALUE) return false;
        std::size_t off = 0;
        while (off < content.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - off, 1u << 20));
            DWORD written = 0;
            if (!::WriteFile(h, content.data() + off, chunk, &written, nullptr) || written == 0) {
                ::CloseHandle(h);
                ::DeleteFileW(path.c_str());
                return false;
            }
            off += static_cast<std::size_t>(written);
        }
        if (!::CloseHandle(h)) {
            ::DeleteFileW(path.c_str());
            return false;
        }
        return true;
#else
        int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        if (::fchmod(fd, 0600) != 0) {
            ::close(fd);
            ::unlink(path.c_str());
            return false;
        }
        std::size_t off = 0;
        while (off < content.size()) {
            auto n = ::write(fd, content.data() + off, content.size() - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ::close(fd);
                ::unlink(path.c_str());
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0) {
            ::unlink(path.c_str());
            return false;
        }
        return true;
#endif
    }

    auto create_unique_private_subdir(
        std::filesystem::path const& parent_dir,
        std::string_view prefix) -> std::expected<std::filesystem::path, std::string> {
        if (parent_dir.empty()) return std::unexpected("parent directory is empty");
        std::error_code ec;
        std::filesystem::create_directories(parent_dir, ec);
        if (ec) return std::unexpected("cannot create secrets directory: " + ec.message());
#ifndef _WIN32
        (void)::chmod(parent_dir.c_str(), 0700);
#endif
        std::string clean_prefix;
        for (unsigned char c : prefix) {
            if (std::isalnum(c) || c == '-' || c == '_') clean_prefix.push_back(static_cast<char>(c));
        }
        if (clean_prefix.empty()) clean_prefix = "import";
        static std::atomic<std::uint64_t> seq{0};
        std::random_device rd;
        for (int attempt = 0; attempt < 16; ++attempt) {
            std::uint64_t const rnd = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
            auto const n = seq.fetch_add(1, std::memory_order_relaxed);
            auto sub = parent_dir / std::format("{}-{:016x}-{}", clean_prefix, rnd, n);
#ifdef _WIN32
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
                return std::unexpected("failed to build owner-only DACL");
            }
            SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
            BOOL ok = ::CreateDirectoryW(sub.c_str(), &sa);
            DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
            ::LocalFree(sd);
            if (ok) return sub;
            if (err == ERROR_ALREADY_EXISTS) continue;
            return std::unexpected("CreateDirectoryW failed");
#else
            if (::mkdir(sub.c_str(), 0700) == 0) {
                (void)::chmod(sub.c_str(), 0700);
                return sub;
            }
            if (errno == EEXIST) continue;
            return std::unexpected("mkdir failed");
#endif
        }
        return std::unexpected("exhausted unique subdirectory attempts");
    }

    auto wipe_and_remove_private_dir(std::filesystem::path const& dir) noexcept -> void {
        if (dir.empty()) return;
        try {
            std::error_code ec;
            auto st = std::filesystem::symlink_status(dir, ec);
            if (ec || !std::filesystem::is_directory(st) || std::filesystem::is_symlink(st)) return;
            std::vector<std::filesystem::path> pending{dir};
            std::filesystem::directory_iterator const end{};
            while (!pending.empty()) {
                auto cur = std::move(pending.back());
                pending.pop_back();
                ec.clear();
                for (auto it = std::filesystem::directory_iterator(cur, ec); !ec && it != end; it.increment(ec)) {
                    auto const entry_path = it->path();
                    std::error_code sec;
                    auto const est = std::filesystem::symlink_status(entry_path, sec);
                    if (sec || std::filesystem::is_symlink(est)) continue;
                    if (std::filesystem::is_directory(est)) {
                        pending.push_back(entry_path);
                        continue;
                    }
                    if (!std::filesystem::is_regular_file(est)) continue;
                    auto sz = std::filesystem::file_size(entry_path, sec);
                    if (!sec && sz > 0 && sz <= 16ULL * 1024ULL * 1024ULL) {
                        if (std::ofstream out(entry_path, std::ios::binary | std::ios::in | std::ios::out); out) {
                            std::string zeros(static_cast<std::size_t>(std::min<std::uintmax_t>(sz, 4096)), '\0');
                            for (std::uintmax_t rem = sz; rem > 0;) {
                                auto chunk = static_cast<std::streamsize>(std::min<std::uintmax_t>(rem, zeros.size()));
                                out.write(zeros.data(), chunk);
                                rem -= static_cast<std::uintmax_t>(chunk);
                            }
                            out.flush();
                        }
                    }
                }
            }
            ec.clear();
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
        }
    }
}
