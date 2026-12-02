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
        auto utf8_to_path_ops(std::string_view s) -> std::filesystem::path {
            return std::filesystem::path(std::u8string_view(
                reinterpret_cast<char8_t const*>(s.data()), s.size()));
        }

        auto path_to_utf8_ops(std::filesystem::path const& p) -> std::string {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
        }

        auto env_str_ops(char const* name) -> std::string {
            char const* v = std::getenv(name);
            return (v && *v) ? std::string(v) : std::string{};
        }

        auto normalize_lex_ops(std::filesystem::path const& p) -> std::filesystem::path {
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            if (!ec && !canon.empty()) return canon;
            return p.lexically_normal();
        }

        auto write_atomic_0600_ops(std::filesystem::path const& path, std::string_view content) -> bool {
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

        auto copy_file_0600_atomic(std::filesystem::path const& src, std::filesystem::path const& dst) -> bool {
            std::ifstream in(src, std::ios::binary);
            if (!in) return false;
            std::ostringstream ss;
            ss << in.rdbuf();
            if (!in.good() && !in.eof()) return false;
            return write_atomic_0600_ops(dst, ss.str());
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

    auto migrate_legacy_desktop_data(
        DesktopPaths const& paths,
        std::vector<std::filesystem::path> const& extra_legacy_dirs) -> LegacyMigrationResult {
        LegacyMigrationResult res{};
        std::error_code ec;
        auto const target_db = paths.db_path();
        if (std::filesystem::exists(target_db, ec) && !ec) return res;

        std::vector<std::filesystem::path> candidates = extra_legacy_dirs;
        if (paths.platform == DesktopPlatform::linux_os) {
            auto home = env_str_ops("HOME");
            if (!home.empty()) {
                auto h = utf8_to_path_ops(home);
                auto xdg_data = env_str_ops("XDG_DATA_HOME");
                auto xdg_cfg = env_str_ops("XDG_CONFIG_HOME");
                candidates.push_back((xdg_data.empty() ? (h / ".local" / "share") : utf8_to_path_ops(xdg_data)) / "nexus");
                candidates.push_back((xdg_cfg.empty() ? (h / ".config") : utf8_to_path_ops(xdg_cfg)) / "nexus");
            }
        } else if (paths.platform == DesktopPlatform::windows) {
            if (auto ap = env_str_ops("APPDATA"); !ap.empty()) candidates.push_back(utf8_to_path_ops(ap) / "Nexus");
            if (auto lp = env_str_ops("LOCALAPPDATA"); !lp.empty()) candidates.push_back(utf8_to_path_ops(lp) / "Nexus");
        } else {
            if (auto home = env_str_ops("HOME"); !home.empty()) {
                candidates.push_back(utf8_to_path_ops(home) / "Library" / "Application Support" / "Nexus");
            }
        }

        for (auto const& cand_dir : candidates) {
            if (cand_dir.empty()) continue;
            if (normalize_lex_ops(cand_dir) == normalize_lex_ops(paths.data_dir)) continue;
            auto legacy_db = cand_dir / "nexus-client.db";
            if (!std::filesystem::is_regular_file(legacy_db, ec) || ec) continue;

            std::filesystem::create_directories(paths.data_dir, ec);
            if (!copy_file_0600_atomic(legacy_db, target_db)) continue;
            for (std::string_view suffix : {"-wal", "-shm"}) {
                auto aux_src = utf8_to_path_ops(path_to_utf8_ops(legacy_db) + std::string(suffix));
                if (std::filesystem::is_regular_file(aux_src, ec) && !ec) {
                    auto aux_dst = utf8_to_path_ops(path_to_utf8_ops(target_db) + std::string(suffix));
                    (void)copy_file_0600_atomic(aux_src, aux_dst);
                }
            }
            auto legacy_secrets = cand_dir / "secrets";
            if (std::filesystem::is_directory(legacy_secrets, ec) && !ec) {
                std::filesystem::create_directories(paths.secrets_dir(), ec);
#ifndef _WIN32
                (void)::chmod(paths.secrets_dir().c_str(), 0700);
#endif
                for (auto const& ent : std::filesystem::directory_iterator(legacy_secrets, ec)) {
                    if (ec || !ent.is_regular_file(ec)) continue;
                    auto dst = paths.secrets_dir() / ent.path().filename();
                    if (!std::filesystem::exists(dst, ec)) (void)copy_file_0600_atomic(ent.path(), dst);
                }
            }
            auto legacy_prefs = cand_dir / "desktop-ui-prefs.json";
            if (std::filesystem::is_regular_file(legacy_prefs, ec) && !ec &&
                !std::filesystem::exists(paths.ui_prefs_path(), ec)) {
                (void)copy_file_0600_atomic(legacy_prefs, paths.ui_prefs_path());
            }
            res.migrated = true;
            res.source_db = legacy_db;
            res.detail = "Migrated legacy desktop database from " + path_to_utf8_ops(legacy_db);
            return res;
        }
        return res;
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
