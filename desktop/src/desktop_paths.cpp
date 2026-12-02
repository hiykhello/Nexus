module;

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

module desktop.paths;

import std;
import desktop.mini_json;

namespace desktop {
    namespace {
        auto utf8_to_path(std::string_view s) -> std::filesystem::path {
            return std::filesystem::path(std::u8string_view(
                reinterpret_cast<char8_t const*>(s.data()), s.size()));
        }

        auto path_to_utf8(std::filesystem::path const& p) -> std::string {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
        }

        auto env_str(char const* name) -> std::string {
            char const* v = std::getenv(name);
            return (v && *v) ? std::string(v) : std::string{};
        }

        auto trim_str(std::string_view sv) -> std::string {
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n'))
                sv.remove_prefix(1);
            while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n'))
                sv.remove_suffix(1);
            return std::string(sv);
        }

        auto has_nul_or_ctrl(std::string_view sv) noexcept -> bool {
            for (unsigned char c : sv) {
                if (c == '\0' || c == '\r' || c == '\n') return true;
            }
            return false;
        }

        auto default_is_executable(std::filesystem::path const& p) -> bool {
            if (p.empty()) return false;
            std::error_code ec;
            if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
#ifdef _WIN32
            return true;
#else
            return ::access(p.c_str(), X_OK) == 0;
#endif
        }

        auto find_in_path_env(std::string_view path_env, std::string_view exe_name, DesktopPlatform plat,
                              std::function<bool(std::filesystem::path const&)> const& is_exec)
            -> std::filesystem::path {
            char const sep = (plat == DesktopPlatform::windows) ? ';' : ':';
            std::size_t pos = 0;
            while (pos < path_env.size()) {
                auto next = path_env.find(sep, pos);
                auto dir_sv = (next == std::string_view::npos)
                    ? path_env.substr(pos) : path_env.substr(pos, next - pos);
                if (!dir_sv.empty()) {
                    auto cand = utf8_to_path(dir_sv) / utf8_to_path(exe_name);
                    if (is_exec(cand)) return cand;
                }
                if (next == std::string_view::npos) break;
                pos = next + 1;
            }
            return {};
        }

        auto normalize_lex(std::filesystem::path const& p) -> std::filesystem::path {
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            if (!ec && !canon.empty()) return canon;
            return p.lexically_normal();
        }

        auto path_is_same_or_inside(std::filesystem::path const& child, std::filesystem::path const& parent) -> bool {
            auto c = normalize_lex(child);
            auto p = normalize_lex(parent);
            if (c.empty() || p.empty()) return false;
            auto ci = c.begin();
            auto pi = p.begin();
            for (; pi != p.end(); ++pi, ++ci) {
                if (ci == c.end() || *ci != *pi) return false;
            }
            return true;
        }

        auto write_atomic_0600(std::filesystem::path const& path, std::string_view content) -> bool {
            std::error_code ec;
            if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
#ifdef _WIN32
            static std::atomic<std::uint64_t> seq{0};
            auto tmp = path;
            tmp += std::format(".tmp.{}.{}", ::GetCurrentProcessId(), seq.fetch_add(1, std::memory_order_relaxed));
            {
                std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
                if (!out) return false;
                out.write(content.data(), static_cast<std::streamsize>(content.size()));
                if (!out.good()) { out.close(); std::filesystem::remove(tmp, ec); return false; }
            }
            if (!::MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                std::filesystem::remove(tmp, ec);
                return false;
            }
            return true;
#else
            static std::atomic<std::uint64_t> seq{0};
            auto tmp = path.parent_path() / std::format(".{}.tmp.{}.{}", path.filename().string(), ::getpid(),
                                                        seq.fetch_add(1, std::memory_order_relaxed));
            int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0) return false;
            if (::fchmod(fd, 0600) != 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
            std::size_t off = 0;
            while (off < content.size()) {
                auto n = ::write(fd, content.data() + off, content.size() - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
                off += static_cast<std::size_t>(n);
            }
            if (::close(fd) != 0 || std::rename(tmp.c_str(), path.c_str()) != 0) {
                ::unlink(tmp.c_str());
                return false;
            }
            return true;
#endif
        }
    }

    auto current_desktop_platform() noexcept -> DesktopPlatform {
#ifdef _WIN32
        return DesktopPlatform::windows;
#elif defined(__APPLE__)
        return DesktopPlatform::macos;
#else
        return DesktopPlatform::linux_os;
#endif
    }

    auto current_executable_dir() -> std::filesystem::path {
#ifdef _WIN32
        std::wstring buf(MAX_PATH, L'\0');
        DWORD n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        while (n == buf.size() && buf.size() < 32768) {
            buf.resize(buf.size() * 2);
            n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        }
        if (n > 0) {
            buf.resize(n);
            return std::filesystem::path(buf).parent_path();
        }
        return std::filesystem::current_path();
#elif defined(__APPLE__)
        std::uint32_t sz = 0;
        (void)::_NSGetExecutablePath(nullptr, &sz);
        if (sz > 0) {
            std::string buf(sz, '\0');
            if (::_NSGetExecutablePath(buf.data(), &sz) == 0) {
                std::error_code ec;
                auto p = std::filesystem::weakly_canonical(std::filesystem::path(buf.c_str()), ec);
                if (!ec && !p.empty()) return p.parent_path();
            }
        }
        return std::filesystem::current_path();
#else
        char buf[PATH_MAX]{};
        auto n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            return std::filesystem::path(buf).parent_path();
        }
        return std::filesystem::current_path();
#endif
    }

    auto detect_path_resolve_env(std::filesystem::path const& exe_dir_override) -> PathResolveEnv {
        PathResolveEnv env{};
        env.platform = current_desktop_platform();
        env.exe_dir = exe_dir_override.empty() ? current_executable_dir() : exe_dir_override;
        env.home_dir = env_str("HOME");
        env.xdg_config_home = env_str("XDG_CONFIG_HOME");
        env.xdg_data_home = env_str("XDG_DATA_HOME");
        env.xdg_cache_home = env_str("XDG_CACHE_HOME");
        env.xdg_state_home = env_str("XDG_STATE_HOME");
        env.xdg_runtime_dir = env_str("XDG_RUNTIME_DIR");
        env.appdata = env_str("APPDATA");
        env.localappdata = env_str("LOCALAPPDATA");
        env.path_env = env_str("PATH");
        env.nexus_data_dir_env = env_str("NEXUS_DATA_DIR");
        env.nexus_core_bin_env = env_str("NEXUS_CORE_BIN");
#ifndef _WIN32
        env.uid = static_cast<std::uint32_t>(::geteuid());
#endif
        std::error_code ec;
        if (!env.exe_dir.empty()) {
            if (env.platform == DesktopPlatform::windows) {
                env.portable_marker = std::filesystem::is_directory(env.exe_dir / "data", ec) && !ec;
            } else {
                env.portable_marker = std::filesystem::exists(env.exe_dir / "portable", ec) && !ec;
            }
        }
        return env;
    }

    auto load_path_overrides(std::filesystem::path const& paths_json) -> DesktopPathOverrides {
        DesktopPathOverrides out{};
        std::ifstream in(paths_json, std::ios::binary);
        if (!in) return out;
        std::ostringstream ss;
        ss << in.rdbuf();
        auto parsed = json_parse(ss.str());
        if (!parsed || !parsed->is_object()) return out;
        auto const& obj = std::get<JsonObject>(parsed->data);
        out.core_binary_path = trim_str(json_get_string(obj, "core_binary_path"));
        out.data_dir = trim_str(json_get_string(obj, "data_dir"));
        out.config_dir = trim_str(json_get_string(obj, "config_dir"));
        out.cache_dir = trim_str(json_get_string(obj, "cache_dir"));
        out.log_dir = trim_str(json_get_string(obj, "log_dir"));
        return out;
    }

    auto save_path_overrides(
        std::filesystem::path const& paths_json,
        DesktopPathOverrides const& overrides) -> std::expected<void, std::string> {
        if (paths_json.empty()) return std::unexpected("empty paths.json target");
        for (auto const* s : {&overrides.core_binary_path, &overrides.data_dir, &overrides.config_dir,
                              &overrides.cache_dir, &overrides.log_dir}) {
            if (has_nul_or_ctrl(*s)) return std::unexpected("invalid control character in path override");
        }
        JsonObject root{
            {"schema_version", static_cast<std::int64_t>(1)},
            {"core_binary_path", trim_str(overrides.core_binary_path)},
            {"data_dir", trim_str(overrides.data_dir)},
            {"config_dir", trim_str(overrides.config_dir)},
            {"cache_dir", trim_str(overrides.cache_dir)},
            {"log_dir", trim_str(overrides.log_dir)},
        };
        if (!write_atomic_0600(paths_json, json_stringify(JsonValue(std::move(root)), true))) {
            return std::unexpected("failed to save paths.json");
        }
        return {};
    }

    auto resolve_desktop_paths(
        PathResolveEnv const& env,
        DesktopPathOverrides const& overrides) -> DesktopPaths {
        DesktopPaths p{};
        p.platform = env.platform;
        p.overrides = overrides;
        auto is_exec = env.is_executable ? env.is_executable : std::function<bool(std::filesystem::path const&)>(default_is_executable);

        auto home = env.home_dir.empty() ? std::filesystem::path(".") : utf8_to_path(env.home_dir);
        if (env.platform == DesktopPlatform::windows) {
            auto appdata = env.appdata.empty() ? (home / "AppData" / "Roaming") : utf8_to_path(env.appdata);
            auto local = env.localappdata.empty() ? (home / "AppData" / "Local") : utf8_to_path(env.localappdata);
            p.bootstrap_config_dir = env.portable_marker ? (env.exe_dir / "data") : (appdata / "NexusDesktop");
            if (env.portable_marker) {
                p.portable = true;
                auto base = env.exe_dir / "data";
                p.config_dir = base;
                p.data_dir = base;
                p.cache_dir = base / "cache";
                p.log_dir = base / "logs";
                p.runtime_dir = base / "runtime";
            } else {
                p.config_dir = appdata / "NexusDesktop";
                p.data_dir = appdata / "NexusDesktop";
                p.cache_dir = local / "NexusDesktop" / "cache";
                p.log_dir = local / "NexusDesktop" / "logs";
                p.runtime_dir = local / "NexusDesktop" / "runtime";
            }
        } else if (env.platform == DesktopPlatform::macos) {
            auto app_sup = home / "Library" / "Application Support" / "NexusDesktop";
            p.bootstrap_config_dir = app_sup;
            p.config_dir = app_sup;
            p.data_dir = app_sup;
            p.cache_dir = home / "Library" / "Caches" / "NexusDesktop";
            p.log_dir = home / "Library" / "Logs" / "NexusDesktop";
            p.runtime_dir = std::filesystem::path("/tmp") / std::format("nexus-desktop-{}", env.uid);
        } else {
            // Linux XDG Base Directory Specification (strictly isolated as `nexus-desktop`)
            auto cfg_root = env.xdg_config_home.empty() ? (home / ".config") : utf8_to_path(env.xdg_config_home);
            auto data_root = env.xdg_data_home.empty() ? (home / ".local" / "share") : utf8_to_path(env.xdg_data_home);
            auto cache_root = env.xdg_cache_home.empty() ? (home / ".cache") : utf8_to_path(env.xdg_cache_home);
            auto state_root = env.xdg_state_home.empty() ? (home / ".local" / "state") : utf8_to_path(env.xdg_state_home);
            p.bootstrap_config_dir = env.portable_marker ? (env.exe_dir / "data") : (cfg_root / "nexus-desktop");
            if (env.portable_marker) {
                p.portable = true;
                auto base = env.exe_dir / "data";
                p.config_dir = base;
                p.data_dir = base;
                p.cache_dir = base / "cache";
                p.log_dir = base / "logs";
            } else {
                p.config_dir = cfg_root / "nexus-desktop";
                p.data_dir = data_root / "nexus-desktop";
                p.cache_dir = cache_root / "nexus-desktop";
                p.log_dir = state_root / "nexus-desktop" / "logs";
            }
            if (!env.xdg_runtime_dir.empty()) {
                p.runtime_dir = utf8_to_path(env.xdg_runtime_dir) / "nexus-desktop";
            } else {
                p.runtime_dir = std::filesystem::path("/tmp") / std::format("nexus-desktop-{}", env.uid);
            }
        }

        // NEXUS_DATA_DIR environment override (portable/testing override)
        if (auto nd = trim_str(env.nexus_data_dir_env); !nd.empty() && !has_nul_or_ctrl(nd)) {
            auto base = utf8_to_path(nd);
            p.data_dir = base;
            p.config_dir = base;
            p.cache_dir = base / "cache";
            p.log_dir = base / "logs";
            p.bootstrap_config_dir = base;
        }

        // Apply host-local paths.json overrides (empty = default)
        if (auto v = trim_str(overrides.config_dir); !v.empty()) p.config_dir = utf8_to_path(v);
        if (auto v = trim_str(overrides.data_dir); !v.empty()) p.data_dir = utf8_to_path(v);
        if (auto v = trim_str(overrides.cache_dir); !v.empty()) p.cache_dir = utf8_to_path(v);
        if (auto v = trim_str(overrides.log_dir); !v.empty()) p.log_dir = utf8_to_path(v);

        // Core binary lookup order (strictly isolated from standalone CLI defaults unless on PATH)
        std::string_view const exe_name = (env.platform == DesktopPlatform::windows) ? "nexus.exe" : "nexus";
        if (auto ov = trim_str(overrides.core_binary_path); !ov.empty()) {
            p.core_binary_path = utf8_to_path(ov);
            p.core_source = CoreBinarySource::user_override;
        } else if (auto ev = trim_str(env.nexus_core_bin_env); !ev.empty()) {
            p.core_binary_path = utf8_to_path(ev);
            p.core_source = CoreBinarySource::user_override;
        } else if (env.platform == DesktopPlatform::linux_os) {
            auto rel_lib = !env.exe_dir.empty()
                ? (env.exe_dir / ".." / "lib" / "nexus-desktop" / exe_name).lexically_normal()
                : std::filesystem::path{};
            auto const sys_lib_path = std::filesystem::path("/usr/lib/nexus-desktop/nexus");
            if (!rel_lib.empty() && rel_lib != sys_lib_path && is_exec(rel_lib)) {
                p.core_binary_path = std::move(rel_lib);
                p.core_source = CoreBinarySource::bundled_adjacent;
            } else if (is_exec(sys_lib_path)) {
                p.core_binary_path = sys_lib_path;
                p.core_source = CoreBinarySource::system_lib;
            } else if (auto sys_exec = std::filesystem::path("/usr/libexec/nexus-desktop/nexus"); is_exec(sys_exec)) {
                p.core_binary_path = std::move(sys_exec);
                p.core_source = CoreBinarySource::system_libexec;
            } else if (!env.exe_dir.empty() && is_exec(env.exe_dir / exe_name)) {
                p.core_binary_path = env.exe_dir / exe_name;
                p.core_source = CoreBinarySource::bundled_adjacent;
            } else if (auto from_path = find_in_path_env(env.path_env, exe_name, env.platform, is_exec); !from_path.empty()) {
                p.core_binary_path = std::move(from_path);
                p.core_source = CoreBinarySource::system_path;
            } else {
                p.core_binary_path = env.exe_dir.empty() ? std::filesystem::path(exe_name) : (env.exe_dir / exe_name);
                p.core_source = CoreBinarySource::missing;
            }
        } else {
            if (!env.exe_dir.empty() && is_exec(env.exe_dir / exe_name)) {
                p.core_binary_path = env.exe_dir / exe_name;
                p.core_source = CoreBinarySource::bundled_adjacent;
            } else if (auto from_path = find_in_path_env(env.path_env, exe_name, env.platform, is_exec); !from_path.empty()) {
                p.core_binary_path = std::move(from_path);
                p.core_source = CoreBinarySource::system_path;
            } else {
                p.core_binary_path = env.exe_dir.empty() ? std::filesystem::path(exe_name) : (env.exe_dir / exe_name);
                p.core_source = CoreBinarySource::missing;
            }
        }
        return p;
    }

    auto resolve_runtime_desktop_paths(std::filesystem::path const& exe_dir) -> DesktopPaths {
        auto env = detect_path_resolve_env(exe_dir);
        auto base = resolve_desktop_paths(env, {});
        auto overrides = load_path_overrides(base.paths_override_file());
        return resolve_desktop_paths(env, overrides);
    }

    auto validate_core_binary_path(std::filesystem::path const& path) -> std::expected<void, std::string> {
        if (path.empty()) return std::unexpected("core binary path is empty");
        auto s = path_to_utf8(path);
        if (has_nul_or_ctrl(s)) return std::unexpected("core binary path contains invalid characters");
        std::error_code ec;
        if (!std::filesystem::exists(path, ec) || ec) return std::unexpected("core binary does not exist");
        if (!std::filesystem::is_regular_file(path, ec) || ec) return std::unexpected("core binary must be a regular file");
#ifndef _WIN32
        if (::access(path.c_str(), X_OK) != 0) return std::unexpected("core binary is not executable");
        struct stat st{};
        if (::stat(path.c_str(), &st) != 0) return std::unexpected("cannot stat core binary");
        if ((st.st_mode & 0002) != 0) return std::unexpected("core binary must not be world-writable");
#endif
        return {};
    }

    auto validate_desktop_paths(DesktopPaths const& paths, bool check_core_exec) -> std::expected<void, std::string> {
        auto check_dir_field = [](std::filesystem::path const& dir, std::string_view label) -> std::expected<void, std::string> {
            if (dir.empty()) return std::unexpected(std::string(label) + " is empty");
            auto u8 = path_to_utf8(dir);
            if (has_nul_or_ctrl(u8)) return std::unexpected(std::string(label) + " contains invalid characters");
            if (!dir.is_absolute()) return std::unexpected(std::string(label) + " must be an absolute path");
            return {};
        };
        if (auto r = check_dir_field(paths.config_dir, "config_dir"); !r) return r;
        if (auto r = check_dir_field(paths.data_dir, "data_dir"); !r) return r;
        if (auto r = check_dir_field(paths.cache_dir, "cache_dir"); !r) return r;
        if (auto r = check_dir_field(paths.log_dir, "log_dir"); !r) return r;
        if (path_is_same_or_inside(paths.data_dir, paths.cache_dir) ||
            path_is_same_or_inside(paths.cache_dir, paths.data_dir)) {
            return std::unexpected("cache_dir and data_dir must not overlap");
        }
        if (check_core_exec) {
            if (auto r = validate_core_binary_path(paths.core_binary_path); !r) return r;
        }
        return {};
    }
}
