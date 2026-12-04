module;
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

module platform.service_manager;
import std;

namespace platform {
    namespace {
        auto write_text_file(std::filesystem::path const& path, std::string_view text) -> std::expected<void, std::string> {
            std::error_code ec;
            if (!path.parent_path().empty()) {
                std::filesystem::create_directories(path.parent_path(), ec);
                if (ec) return std::unexpected("failed creating directory: " + ec.message());
            }
            std::ofstream out(path, std::ios::out | std::ios::trunc);
            if (!out) return std::unexpected("failed opening service file for write: " + path.string());
            out.write(text.data(), static_cast<std::streamsize>(text.size())); out.close();
            return out ? std::expected<void, std::string>{} : std::unexpected("failed writing service file: " + path.string());
        }
    }

#if defined(_WIN32)
    namespace {
        auto to_wide(std::string_view text) -> std::wstring {
            if (text.empty()) return {};
            int len = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            if (len <= 0) return {};
            std::wstring out(static_cast<std::size_t>(len), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len);
            return out;
        }
    }

    auto install_service(ServiceSpec const& spec, std::string const& output_dir_override, bool dry_run) -> std::expected<std::string, std::string> {
        auto cmd = render_windows_service_command(spec);
        if (!cmd) return std::unexpected(cmd.error());
        if (dry_run) return *cmd;
        if (!output_dir_override.empty()) {
            auto dest = std::filesystem::path(output_dir_override) / (spec.name + ".service-cmd.txt");
            if (auto ok = write_text_file(dest, *cmd); !ok) return std::unexpected(ok.error());
            return dest.string();
        }
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
        if (!scm) return std::unexpected("OpenSCManagerW failed (Administrator privileges required)");
        auto wname = to_wide(spec.name), wdesc = to_wide(spec.description), wcmd = to_wide(*cmd);
        SC_HANDLE svc = ::CreateServiceW(scm, wname.c_str(), wdesc.c_str(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, wcmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) { DWORD err = ::GetLastError(); ::CloseServiceHandle(scm); return std::unexpected(std::format("CreateServiceW failed (error={})", err)); }
        ::CloseServiceHandle(svc); ::CloseServiceHandle(scm);
        return spec.name;
    }

    auto uninstall_service(std::string const& name, bool, bool dry_run, std::string const& output_dir_override) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name}, false); !ok) return ok;
        if (dry_run) return {};
        if (!output_dir_override.empty()) {
            std::error_code ec; std::filesystem::remove(std::filesystem::path(output_dir_override) / (name + ".service-cmd.txt"), ec);
            return {};
        }
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return std::unexpected("OpenSCManagerW failed");
        auto wname = to_wide(name); SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), DELETE);
        if (!svc) { ::CloseServiceHandle(scm); return std::unexpected("service not found"); }
        BOOL deleted = ::DeleteService(svc); ::CloseServiceHandle(svc); ::CloseServiceHandle(scm);
        return deleted ? std::expected<void, std::string>{} : std::unexpected("DeleteService failed");
    }

    auto control_service(std::string const& name, std::string_view action, bool) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name}, false); !ok) return ok;
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return std::unexpected("OpenSCManagerW failed");
        auto wname = to_wide(name);
        SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), action == "start" ? SERVICE_START : (SERVICE_STOP | SERVICE_START));
        if (!svc) { ::CloseServiceHandle(scm); return std::unexpected("service not found"); }
        bool ok = true; SERVICE_STATUS st{};
        if (action == "stop" || action == "restart") ok = ::ControlService(svc, SERVICE_CONTROL_STOP, &st) != 0;
        if (action == "start" || action == "restart") ok = ::StartServiceW(svc, 0, nullptr) != 0 && ok;
        ::CloseServiceHandle(svc); ::CloseServiceHandle(scm);
        return ok ? std::expected<void, std::string>{} : std::unexpected("service control operation failed");
    }

    auto query_service_status(std::string const& name, bool) -> ServiceStatus {
        ServiceStatus out{.unit_path = name, .backend = "windows-scm"};
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return out;
        auto wname = to_wide(name);
        if (SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), SERVICE_QUERY_STATUS)) {
            out.installed = true; SERVICE_STATUS ss{};
            if (::QueryServiceStatus(svc, &ss)) {
                out.state = ss.dwCurrentState == SERVICE_RUNNING ? ServiceState::running
                    : ss.dwCurrentState == SERVICE_STOPPED ? ServiceState::stopped : ServiceState::unknown;
            }
            ::CloseServiceHandle(svc);
        }
        ::CloseServiceHandle(scm);
        return out;
    }
#else
    namespace {
        struct CmdResult { bool spawned = false, stdin_complete = true; int exit_code = -1; std::string output; };

        auto run_cmd_capture(char const* const argv[], bool capture_stdout, bool capture_stderr,
            std::string_view stdin_bytes = {}, bool trim_eol = true) -> CmdResult {
            int pipefd[2]{-1, -1}, inpipe[2]{-1, -1};
            bool const capture = capture_stdout || capture_stderr, has_stdin = !stdin_bytes.empty();
            auto close_pipes = [&]() noexcept {
                for (int* p : {pipefd, inpipe}) { if (p[0] >= 0) ::close(p[0]); if (p[1] >= 0) ::close(p[1]); }
            };
            auto hoist_fd = [](int& fd) noexcept -> bool {
                if (fd < 0 || fd > 2) return true;
                int n = ::fcntl(fd, F_DUPFD_CLOEXEC, 3);
                if (n < 0) return false;
                ::close(fd); fd = n; return true;
            };
            auto set_nb = [](int fd) noexcept -> bool {
                int fl = ::fcntl(fd, F_GETFL, 0);
                return fl >= 0 && ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
            };
            if (capture && (::pipe(pipefd) != 0 || !hoist_fd(pipefd[0]) || !hoist_fd(pipefd[1]) || !set_nb(pipefd[0]))) { close_pipes(); return {}; }
            if (has_stdin) {
                if (::pipe(inpipe) != 0 || !hoist_fd(inpipe[0]) || !hoist_fd(inpipe[1]) || !set_nb(inpipe[1])) { close_pipes(); return {}; }
#ifdef F_SETNOSIGPIPE
                if (::fcntl(inpipe[1], F_SETNOSIGPIPE, 1) != 0) { close_pipes(); return {}; }
#endif
            }
            pid_t pid = ::fork();
            if (pid < 0) { close_pipes(); return {}; }
            if (pid == 0) {
                if (int devnull = ::open("/dev/null", O_WRONLY); devnull >= 0) {
                    if (!hoist_fd(devnull)) ::_exit(127);
                    if (!capture_stderr && ::dup2(devnull, STDERR_FILENO) < 0) ::_exit(127);
                    if (!capture_stdout && ::dup2(devnull, STDOUT_FILENO) < 0) ::_exit(127);
                    ::close(devnull);
                }
                if (has_stdin) { ::close(inpipe[1]); if (::dup2(inpipe[0], STDIN_FILENO) < 0) ::_exit(127); ::close(inpipe[0]); }
                if (capture) {
                    ::close(pipefd[0]);
                    if (capture_stdout && ::dup2(pipefd[1], STDOUT_FILENO) < 0) ::_exit(127);
                    if (capture_stderr && ::dup2(pipefd[1], STDERR_FILENO) < 0) ::_exit(127);
                    ::close(pipefd[1]);
                }
                ::execvp(argv[0], const_cast<char* const*>(argv)); ::_exit(127);
            }
            int in_fd = -1, out_fd = -1;
            if (has_stdin) { ::close(inpipe[0]); in_fd = inpipe[1]; }
            if (capture) { ::close(pipefd[1]); out_fd = pipefd[0]; }
            CmdResult res{}; std::size_t in_off = 0;
            while (in_fd >= 0 || out_fd >= 0) {
                struct pollfd fds[2]{}; nfds_t nfds = 0; int in_i = -1, out_i = -1;
                if (in_fd >= 0) { in_i = static_cast<int>(nfds); fds[nfds++] = {in_fd, POLLOUT, 0}; }
                if (out_fd >= 0) { out_i = static_cast<int>(nfds); fds[nfds++] = {out_fd, POLLIN, 0}; }
                if (::poll(fds, nfds, -1) < 0) { if (errno == EINTR) continue; break; }
                if (in_i >= 0) {
                    if (fds[in_i].revents & (POLLERR | POLLHUP | POLLNVAL)) { ::close(in_fd); in_fd = -1; }
                    else if (fds[in_i].revents & POLLOUT) {
                        auto n = ::write(in_fd, stdin_bytes.data() + in_off, stdin_bytes.size() - in_off);
                        if (n > 0) { in_off += static_cast<std::size_t>(n); if (in_off >= stdin_bytes.size()) { ::close(in_fd); in_fd = -1; } }
                        else if (!(n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) { ::close(in_fd); in_fd = -1; }
                    }
                }
                if (out_i >= 0 && (fds[out_i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                    char buf[256]; auto n = ::read(out_fd, buf, sizeof(buf));
                    if (n > 0) {
                        if (res.output.size() < 4096) res.output.append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), 4096 - res.output.size()));
                    } else if (!(n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) { ::close(out_fd); out_fd = -1; }
                }
            }
            if (in_fd >= 0) ::close(in_fd);
            if (out_fd >= 0) ::close(out_fd);
            res.stdin_complete = (!has_stdin || in_off == stdin_bytes.size());
            if (trim_eol) while (!res.output.empty() && (res.output.back() == '\n' || res.output.back() == '\r')) res.output.pop_back();
            int status = 0;
            for (;;) {
                auto w = ::waitpid(pid, &status, 0);
                if (w < 0 && errno == EINTR) continue;
                if (w == pid && WIFEXITED(status)) { res.spawned = true; res.exit_code = WEXITSTATUS(status); }
                break;
            }
            return res;
        }

        auto run_cmd(char const* const argv[], std::string* out = nullptr) -> bool {
            auto res = run_cmd_capture(argv, out != nullptr, false);
            if (out) *out = std::move(res.output);
            return res.spawned && res.exit_code == 0;
        }
#ifdef __APPLE__
        auto read_text_file(std::filesystem::path const& path, bool require_non_empty = true)
            -> std::expected<std::string, std::string> {
            int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) return std::unexpected(std::format("failed opening '{}': {}", path.string(), std::error_code(errno, std::generic_category()).message()));
            struct stat st{};
            if (::fstat(fd, &st) != 0) { int err = errno; ::close(fd); return std::unexpected(std::format("failed stating '{}': {}", path.string(), std::error_code(err, std::generic_category()).message())); }
            if (!S_ISREG(st.st_mode)) { ::close(fd); return std::unexpected("service file is not a regular file: " + path.string()); }
            std::string content; char buf[4096];
            for (;;) {
                auto n = ::read(fd, buf, sizeof(buf));
                if (n < 0) {
                    if (errno == EINTR) continue;
                    int err = errno; ::close(fd);
                    return std::unexpected(std::format("failed reading '{}': {}", path.string(), std::error_code(err, std::generic_category()).message()));
                }
                if (n == 0) break;
                if (content.size() + static_cast<std::size_t>(n) > 1024u * 1024u) { ::close(fd); return std::unexpected("service file exceeds 1 MiB limit: " + path.string()); }
                content.append(buf, static_cast<std::size_t>(n));
            }
            ::close(fd);
            if (require_non_empty && content.empty()) return std::unexpected("service file is empty: " + path.string());
            return content;
        }

        auto verify_launchd_plist_label_bytes(std::string_view plist_bytes, std::string_view expected_label,
            std::string_view path_desc) -> std::expected<void, std::string> {
            if (plist_bytes.empty()) return std::unexpected(std::format("empty launchd plist '{}'", path_desc));
            auto res = run_cmd_capture((char const* const[]){"plutil", "-extract", "Label", "json", "-o", "-", "-", nullptr}, true, false, plist_bytes, false);
            if (!res.spawned || res.exit_code == 127) return std::unexpected(std::format("failed invoking plutil for '{}'", path_desc));
            if (res.exit_code != 0 || !res.stdin_complete) return std::unexpected(std::format("invalid launchd plist '{}' (plutil exit {})", path_desc, res.exit_code));
            auto quoted = std::format("\"{}\"", expected_label);
            if (res.output != quoted && res.output != quoted + "\n")
                return std::unexpected(std::format("launchd plist '{}' Label does not match {}", path_desc, quoted));
            return {};
        }

        auto launchd_job_absent(CmdResult const& res) noexcept -> bool {
            return res.spawned && res.exit_code != 127 &&
                (res.exit_code == 3 || res.exit_code == 113 ||
                 res.output.contains("Could not find service") || res.output.contains("No such process"));
        }

        auto launchd_target(std::string_view label, bool user_scope) -> std::string {
            return user_scope ? std::format("gui/{}/{}", ::getuid(), label) : std::format("system/{}", label);
        }

        auto probe_launchd_job_output(std::string_view label, bool user_scope) -> std::expected<std::optional<std::string>, std::string> {
            auto target = launchd_target(label, user_scope);
            auto probe = run_cmd_capture((char const* const[]){"launchctl", "print", target.c_str(), nullptr}, true, true);
            if (!probe.spawned || probe.exit_code == 127) return std::unexpected(std::format("failed invoking launchctl for job {}", label));
            if (probe.exit_code == 0) return std::optional<std::string>(std::move(probe.output));
            if (launchd_job_absent(probe)) return std::optional<std::string>{};
            return std::unexpected(std::format("failed probing launchd job {} (exit {}): {}", label, probe.exit_code, probe.output.empty() ? "launchctl print failed" : probe.output));
        }
        auto bootout_launchd_job(std::string_view label, bool user_scope, bool skip_if_gui_helper = false) -> std::expected<bool, std::string> {
            auto loaded = probe_launchd_job_output(label, user_scope);
            if (!loaded) return std::unexpected(loaded.error());
            if (!*loaded) return false;
            if (is_gui_helper_launchctl_output(**loaded)) {
                if (skip_if_gui_helper) return false;
                return std::unexpected(std::format("refusing to unload GUI helper launchd job {}", label));
            }
            auto target = launchd_target(label, user_scope);
            auto res = run_cmd_capture((char const* const[]){"launchctl", "bootout", target.c_str(), nullptr}, true, true);
            if (!res.spawned || res.exit_code == 127) return std::unexpected(std::format("failed invoking launchctl bootout for job {}", label));
            if (res.exit_code != 0 && !launchd_job_absent(res)) {
                auto check = run_cmd_capture((char const* const[]){"launchctl", "print", target.c_str(), nullptr}, true, true);
                if (!launchd_job_absent(check))
                    return std::unexpected(std::format("failed to bootout launchd job {} (exit {}): {}", label, res.exit_code, res.output.empty() ? "launchctl bootout failed" : res.output));
            }
            return true;
        }
        auto find_loaded_standalone_label(std::string_view name, bool user_scope) -> std::expected<std::optional<std::string>, std::string> {
            std::vector<std::string> cands{launchd_service_label(name)};
            for (auto const& l : legacy_launchd_service_labels(name)) cands.push_back(l);
            for (auto const& c : cands) {
                auto lp_out = probe_launchd_job_output(c, user_scope); if (!lp_out) return std::unexpected(lp_out.error());
                if (*lp_out && !is_gui_helper_launchctl_output(**lp_out)) return std::optional<std::string>(c);
            }
            return std::optional<std::string>{};
        }
        enum class LegacyPlistKind : std::uint8_t { absent, gui_helper, standalone };
        auto inspect_launchd_plist(std::filesystem::path const& path, std::string_view lbl) -> std::expected<std::pair<LegacyPlistKind, std::string>, std::string> {
            std::error_code ec; auto st = std::filesystem::symlink_status(path, ec);
            if (ec == std::errc::no_such_file_or_directory || (!ec && !std::filesystem::exists(st))) return std::pair<LegacyPlistKind, std::string>{LegacyPlistKind::absent, {}};
            if (ec) return std::unexpected(std::format("failed inspecting '{}': {}", path.string(), ec.message()));
            if (st.type() == std::filesystem::file_type::directory) return std::unexpected(std::format("launchd plist '{}' is a directory", path.string()));
            auto bytes = read_text_file(path, true); if (!bytes) return std::unexpected(bytes.error());
            if (is_gui_helper_launchd_plist(*bytes)) return std::pair<LegacyPlistKind, std::string>{LegacyPlistKind::gui_helper, {}};
            if (auto ok = verify_launchd_plist_label_bytes(*bytes, lbl, path.string()); !ok) return std::unexpected(ok.error());
            return std::pair<LegacyPlistKind, std::string>{LegacyPlistKind::standalone, std::move(*bytes)};
        }
        auto bootstrap_launchd_job(std::string const& domain, std::filesystem::path const& plist_path) -> std::expected<void, std::string> {
            auto pstr = plist_path.string();
            auto res = run_cmd_capture((char const* const[]){"launchctl", "bootstrap", domain.c_str(), pstr.c_str(), nullptr}, true, true);
            if (!res.spawned || res.exit_code == 127) return std::unexpected(std::format("failed invoking launchctl bootstrap for '{}'", pstr));
            if (res.exit_code != 0) return std::unexpected(std::format("failed to bootstrap launchd plist '{}' (exit {}): {}", pstr, res.exit_code, res.output.empty() ? "launchctl bootstrap failed" : res.output));
            return {};
        }
#else
        auto run_systemctl(bool user_scope, char const* a1, char const* a2 = nullptr, char const* a3 = nullptr, std::string* out = nullptr) -> bool {
            char const* argv[6]{}; int i = 0;
            argv[i++] = "systemctl"; if (user_scope) argv[i++] = "--user";
            argv[i++] = a1; if (a2) argv[i++] = a2; if (a3) argv[i++] = a3; argv[i] = nullptr;
            return run_cmd(argv, out);
        }
#endif
    }

    auto install_service(ServiceSpec const& spec, std::string const& output_dir_override, bool dry_run)
        -> std::expected<std::string, std::string> {
#ifdef __APPLE__
        auto rendered = render_launchd_plist(spec); auto label = launchd_service_label(spec.name);
        auto filename = std::format("{}.plist", label);
#else
        auto rendered = render_systemd_unit(spec); auto filename = std::format("{}.service", spec.name);
#endif
        if (!rendered) return std::unexpected(rendered.error());
        if (dry_run) return *rendered;
        std::filesystem::path dest = output_dir_override.empty()
            ? std::filesystem::path(default_unit_path(spec)) : (std::filesystem::path(output_dir_override) / filename);
#ifdef __APPLE__
        std::error_code exist_ec; bool const had_dest = std::filesystem::exists(dest, exist_ec);
        if (exist_ec) return std::unexpected(std::format("failed inspecting '{}': {}", dest.string(), exist_ec.message()));
        std::string prev_dest;
        if (had_dest) {
            auto prev = read_text_file(dest, false);
            if (!prev) return std::unexpected(prev.error());
            if (is_gui_helper_launchd_plist(*prev))
                return std::unexpected(std::format("refusing to overwrite GUI helper launchd plist '{}'", dest.string()));
            prev_dest = std::move(*prev);
        }
        auto rollback_dest = [&]() -> std::string {
            if (had_dest) { auto ok = write_text_file(dest, prev_dest); return ok ? std::string{} : ("rollback restore: " + ok.error()); }
            std::error_code rm_ec; (void)std::filesystem::remove(dest, rm_ec);
            return rm_ec ? std::format("rollback remove '{}': {}", dest.string(), rm_ec.message()) : std::string{};
        };
        if (!output_dir_override.empty()) {
            if (auto ok = write_text_file(dest, *rendered); !ok) { auto rb = rollback_dest(); return std::unexpected(rb.empty() ? ok.error() : std::format("{}; {}", ok.error(), rb)); }
            return dest.string();
        }
        auto canonical_loaded = probe_launchd_job_output(label, spec.user_scope);
        if (!canonical_loaded) return std::unexpected(canonical_loaded.error());
        if (*canonical_loaded) {
            if (is_gui_helper_launchctl_output(**canonical_loaded))
                return std::unexpected(std::format("refusing to replace GUI helper launchd job {}", label));
            if (!had_dest || prev_dest.empty()) return std::unexpected(std::format("loaded launchd job {} has no valid restore plist at '{}'", label, dest.string()));
            if (auto ok = verify_launchd_plist_label_bytes(prev_dest, label, dest.string()); !ok) return std::unexpected(std::format("loaded launchd job {} restore plist invalid: {}", label, ok.error()));
        }
        struct LegacyTarget { std::string label; std::filesystem::path path; std::string prev_bytes; bool was_loaded = false, removed = false; };
        std::vector<LegacyTarget> legacy_targets;
        for (auto const& leg : legacy_launchd_service_labels(spec.name)) {
            auto lp = std::filesystem::path(launchd_plist_path(leg, spec.user_scope));
            auto insp = inspect_launchd_plist(lp, leg);
            if (!insp) return std::unexpected(insp.error());
            if (insp->first == LegacyPlistKind::gui_helper) continue;
            auto lp_out = probe_launchd_job_output(leg, spec.user_scope);
            if (!lp_out) return std::unexpected(lp_out.error());
            if (*lp_out && is_gui_helper_launchctl_output(**lp_out)) continue;
            if (insp->first == LegacyPlistKind::standalone) { legacy_targets.push_back({leg, std::move(lp), std::move(insp->second), false, false}); continue; }
            if (*lp_out) return std::unexpected(std::format("loaded legacy launchd job {} has no restore plist at '{}'", leg, lp.string()));
        }
        auto domain = spec.user_scope ? std::format("gui/{}", ::getuid()) : std::string("system");
        auto fail_with = [&](std::string err, bool undo_dest, bool restore_canonical, bool restore_legacy) -> std::expected<std::string, std::string> {
            bool dest_ok = true;
            if (undo_dest) if (auto rb = rollback_dest(); !rb.empty()) { err += "; " + rb; dest_ok = false; }
            if (dest_ok && restore_canonical && had_dest) if (auto ok = bootstrap_launchd_job(domain, dest); !ok) err += "; rollback canonical: " + ok.error();
            if (restore_legacy) for (auto const& lt : legacy_targets) {
                if (lt.removed) if (auto wf = write_text_file(lt.path, lt.prev_bytes); !wf) { err += "; rollback legacy file: " + wf.error(); continue; }
                if (lt.was_loaded) if (auto ok = bootstrap_launchd_job(domain, lt.path); !ok) err += "; rollback legacy: " + ok.error();
            }
            return std::unexpected(std::move(err));
        };
        bool canonical_was_loaded = false;
        if (*canonical_loaded) { auto stopped = bootout_launchd_job(label, spec.user_scope); if (!stopped) return fail_with(stopped.error(), false, false, false); canonical_was_loaded = *stopped; }
        for (auto& lt : legacy_targets) { auto stopped = bootout_launchd_job(lt.label, spec.user_scope, true); if (!stopped) return fail_with(stopped.error(), false, canonical_was_loaded, true); lt.was_loaded = *stopped; }
        if (auto ok = write_text_file(dest, *rendered); !ok) return fail_with(ok.error(), true, canonical_was_loaded, true);
        if (auto booted = bootstrap_launchd_job(domain, dest); !booted) return fail_with(booted.error(), true, canonical_was_loaded, true);
        for (auto& lt : legacy_targets) {
            std::error_code rm_ec; (void)std::filesystem::remove(lt.path, rm_ec);
            if (rm_ec && rm_ec != std::errc::no_such_file_or_directory) {
                std::string err = std::format("failed removing legacy launchd plist '{}': {}", lt.path.string(), rm_ec.message());
                if (auto bo = bootout_launchd_job(label, spec.user_scope); !bo)
                    return std::unexpected(std::format("{}; rollback unload failed: {}", err, bo.error()));
                return fail_with(std::move(err), true, canonical_was_loaded, true);
            }
            lt.removed = true;
        }
#else
        if (auto ok = write_text_file(dest, *rendered); !ok) return std::unexpected(ok.error());
        if (output_dir_override.empty()) (void)run_systemctl(spec.user_scope, "daemon-reload");
#endif
        return dest.string();
    }

    auto uninstall_service(std::string const& name, bool user_scope, bool dry_run,
        std::string const& output_dir_override) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (dry_run) return {};
#ifdef __APPLE__
        auto remove_one = [&](std::string_view lbl, bool skip_gui) -> std::expected<void, std::string> {
            auto path = std::filesystem::path(launchd_plist_path(lbl, user_scope, output_dir_override));
            if (output_dir_override.empty()) if (auto stopped = bootout_launchd_job(lbl, user_scope, skip_gui); !stopped) return std::unexpected(stopped.error());
            std::error_code ec; (void)std::filesystem::remove(path, ec);
            if (ec && ec != std::errc::no_such_file_or_directory) return std::unexpected(std::format("failed removing launchd plist '{}': {}", path.string(), ec.message()));
            return {};
        };
        auto canonical = launchd_service_label(name); auto cp = std::filesystem::path(launchd_plist_path(canonical, user_scope, output_dir_override));
        if (auto ci = inspect_launchd_plist(cp, canonical); !ci) return std::unexpected(ci.error());
        else if (ci->first == LegacyPlistKind::gui_helper) return std::unexpected(std::format("refusing to uninstall GUI helper launchd plist '{}'", cp.string()));
        if (auto ok = remove_one(canonical, false); !ok) return ok;
        for (auto const& leg : legacy_launchd_service_labels(name)) {
            auto lp = std::filesystem::path(launchd_plist_path(leg, user_scope, output_dir_override));
            auto insp = inspect_launchd_plist(lp, leg);
            if (!insp) return std::unexpected(insp.error());
            if (insp->first == LegacyPlistKind::gui_helper) continue;
            if (output_dir_override.empty()) {
                auto lp_out = probe_launchd_job_output(leg, user_scope); if (!lp_out) return std::unexpected(lp_out.error());
                if (*lp_out && is_gui_helper_launchctl_output(**lp_out)) continue;
                if (insp->first != LegacyPlistKind::standalone && *lp_out) {
                    if (auto stopped = bootout_launchd_job(leg, user_scope, true); !stopped) return std::unexpected(stopped.error());
                    continue;
                }
            }
            if (insp->first == LegacyPlistKind::standalone) { if (auto ok = remove_one(leg, true); !ok) return ok; }
        }
#else
        auto path = output_dir_override.empty()
            ? std::filesystem::path(default_unit_path({.name = name, .user_scope = user_scope}))
            : (std::filesystem::path(output_dir_override) / std::format("{}.service", name));
        if (output_dir_override.empty()) (void)run_systemctl(user_scope, "disable", "--now", name.c_str());
        std::error_code ec; std::filesystem::remove(path, ec);
        if (output_dir_override.empty()) (void)run_systemctl(user_scope, "daemon-reload");
#endif
        return {};
    }

    auto control_service(std::string const& name, std::string_view action, bool user_scope) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (action != "start" && action != "stop" && action != "restart") return std::unexpected("unsupported service action");
#ifdef __APPLE__
        auto unit = resolve_launchd_unit(name, user_scope);
        std::string label = unit.label;
        auto cur_out = probe_launchd_job_output(label, user_scope);
        if (!cur_out) return std::unexpected(cur_out.error());
        if (*cur_out && is_gui_helper_launchctl_output(**cur_out)) return std::unexpected(std::format("refusing to control GUI helper launchd job {}", label));
        if (action == "start") {
            if (!unit.installed) return std::unexpected("service plist not installed");
            auto found = find_loaded_standalone_label(name, user_scope);
            if (!found) return std::unexpected(found.error());
            if (*found && *found != label) return std::unexpected("legacy service job is already running; stop or reinstall first");
        } else if (!*cur_out) {
            auto found = find_loaded_standalone_label(name, user_scope);
            if (!found) return std::unexpected(found.error());
            if (*found) label = *found;
        }
        auto dom = user_scope ? std::format("gui/{}", ::getuid()) : std::string("system"); auto svc = std::format("{}/{}", dom, label);
        if (action == "restart")
            return run_cmd((char const* const[]){"launchctl", "kickstart", "-k", svc.c_str(), nullptr}) ? std::expected<void, std::string>{} : std::unexpected("launchctl kickstart failed");
        if (action == "start")
            return run_cmd((char const* const[]){"launchctl", "bootstrap", dom.c_str(), unit.plist_path.c_str(), nullptr}) ? std::expected<void, std::string>{} : std::unexpected("launchctl operation failed");
        return run_cmd((char const* const[]){"launchctl", "bootout", svc.c_str(), nullptr}) ? std::expected<void, std::string>{} : std::unexpected("launchctl operation failed");
#else
        std::string act(action);
        return run_systemctl(user_scope, act.c_str(), name.c_str()) ? std::expected<void, std::string>{} : std::unexpected("systemctl " + act + " failed");
#endif
    }

    auto query_service_status(std::string const& name, bool user_scope) -> ServiceStatus {
        ServiceStatus st{.unit_path = default_unit_path({.name = name, .user_scope = user_scope})};
#ifdef __APPLE__
        st.backend = "launchd";
        if (!validate_service_spec({.name = name, .user_scope = user_scope}, false)) return st;
        auto unit = resolve_launchd_unit(name, user_scope);
        st.unit_path = unit.plist_path; st.installed = unit.installed;
        if (st.installed) {
            auto out = probe_launchd_job_output(unit.label, user_scope);
            if (out && *out && !is_gui_helper_launchctl_output(**out)) { st.state = ServiceState::running; return st; }
            auto found = find_loaded_standalone_label(name, user_scope);
            st.state = (found && *found) ? ServiceState::running : ServiceState::stopped;
            return st;
        }
        if (auto found = find_loaded_standalone_label(name, user_scope); found && *found) {
            st.installed = true; st.state = ServiceState::running; st.unit_path = {};
        }
        return st;
#else
        st.backend = "systemd";
        if (validate_service_spec({.name = name, .user_scope = user_scope}, false)) { std::error_code ec; st.installed = std::filesystem::exists(st.unit_path, ec); }
        if (!st.installed) return st;
        std::string out;
        bool active = run_systemctl(user_scope, "is-active", name.c_str(), nullptr, &out);
        st.detail = out;
        st.state = active ? ServiceState::running : (out == "inactive" || out == "failed") ? ServiceState::stopped : ServiceState::unknown;
#endif
        return st;
    }
#endif
}
