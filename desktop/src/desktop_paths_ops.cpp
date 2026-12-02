module;

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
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
}
