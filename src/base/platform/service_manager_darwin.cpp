module;
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module platform.service_manager;
import std;

namespace platform {
    namespace {
        using service_manager_detail::PosixCmdResult;
        using service_manager_detail::run_service_cmd;
        using service_manager_detail::run_service_cmd_capture;
        using service_manager_detail::write_service_file_posix;

        auto read_text_file(std::filesystem::path const& path, bool require_non_empty = true)
            -> std::expected<std::string, std::string> {
            int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
            if (fd < 0)
                return std::unexpected(std::format("failed opening '{}': {}", path.string(),
                    std::error_code(errno, std::generic_category()).message()));
            struct stat st{};
            if (::fstat(fd, &st) != 0) {
                int err = errno;
                ::close(fd);
                return std::unexpected(std::format("failed stating '{}': {}", path.string(),
                    std::error_code(err, std::generic_category()).message()));
            }
            if (!S_ISREG(st.st_mode)) {
                ::close(fd);
                return std::unexpected("service file is not a regular file: " + path.string());
            }
            std::string content;
            char buf[4096];
            for (;;) {
                auto n = ::read(fd, buf, sizeof(buf));
                if (n < 0) {
                    if (errno == EINTR) continue;
                    int err = errno;
                    ::close(fd);
                    return std::unexpected(std::format("failed reading '{}': {}", path.string(),
                        std::error_code(err, std::generic_category()).message()));
                }
                if (n == 0) break;
                if (content.size() + static_cast<std::size_t>(n) > 1024u * 1024u) {
                    ::close(fd);
                    return std::unexpected("service file exceeds 1 MiB limit: " + path.string());
                }
                content.append(buf, static_cast<std::size_t>(n));
            }
            ::close(fd);
            if (require_non_empty && content.empty()) return std::unexpected("service file is empty: " + path.string());
            return content;
        }

        auto verify_launchd_plist_label_bytes(std::string_view plist_bytes, std::string_view expected_label,
            std::string_view path_desc) -> std::expected<void, std::string> {
            if (plist_bytes.empty()) return std::unexpected(std::format("empty launchd plist '{}'", path_desc));
            auto res = run_service_cmd_capture(
                (char const* const[]){"plutil", "-extract", "Label", "json", "-o", "-", "-", nullptr},
                true, false, plist_bytes, false);
            if (!res.spawned || res.exit_code == 127)
                return std::unexpected(std::format("failed invoking plutil for '{}'", path_desc));
            if (res.exit_code != 0 || !res.stdin_complete)
                return std::unexpected(std::format("invalid launchd plist '{}' (plutil exit {})", path_desc, res.exit_code));
            auto quoted = std::format("\"{}\"", expected_label);
            if (res.output != quoted && res.output != quoted + "\n")
                return std::unexpected(std::format("launchd plist '{}' Label does not match {}", path_desc, quoted));
            return {};
        }

        auto validate_existing_launchd_plist(std::filesystem::path const& path, std::string_view expected_label,
            bool allow_missing) -> std::expected<std::optional<std::string>, std::string> {
            std::error_code ec;
            auto st = std::filesystem::symlink_status(path, ec);
            if (ec == std::errc::no_such_file_or_directory || (!ec && !std::filesystem::exists(st))) {
                if (allow_missing) return std::optional<std::string>{};
                return std::unexpected("service plist not installed");
            }
            if (ec) return std::unexpected(std::format("failed inspecting '{}': {}", path.string(), ec.message()));
            if (st.type() == std::filesystem::file_type::symlink)
                return std::unexpected(std::format("launchd plist '{}' must not be a symlink", path.string()));
            if (st.type() == std::filesystem::file_type::directory)
                return std::unexpected(std::format("launchd plist '{}' is a directory", path.string()));
            if (st.type() != std::filesystem::file_type::regular)
                return std::unexpected(std::format("launchd plist '{}' is not a regular file", path.string()));
            auto bytes = read_text_file(path, true);
            if (!bytes) return std::unexpected(bytes.error());
            if (auto ok = verify_launchd_plist_label_bytes(*bytes, expected_label, path.string()); !ok)
                return std::unexpected(ok.error());
            return std::optional<std::string>(std::move(*bytes));
        }

        auto launchd_job_absent(PosixCmdResult const& res) noexcept -> bool {
            return res.spawned && res.exit_code != 127 &&
                (res.exit_code == 3 || res.exit_code == 113 ||
                 res.output.contains("Could not find service") || res.output.contains("No such process"));
        }

        auto launchd_target(std::string_view label, bool user_scope) -> std::string {
            return user_scope ? std::format("gui/{}/{}", ::getuid(), label) : std::format("system/{}", label);
        }

        auto probe_launchd_job_output(std::string_view label, bool user_scope)
            -> std::expected<std::optional<std::string>, std::string> {
            auto target = launchd_target(label, user_scope);
            auto probe = run_service_cmd_capture(
                (char const* const[]){"launchctl", "print", target.c_str(), nullptr}, true, true);
            if (!probe.spawned || probe.exit_code == 127)
                return std::unexpected(std::format("failed invoking launchctl for job {}", label));
            if (probe.exit_code == 0) return std::optional<std::string>(std::move(probe.output));
            if (launchd_job_absent(probe)) return std::optional<std::string>{};
            return std::unexpected(std::format("failed probing launchd job {} (exit {}): {}", label, probe.exit_code,
                probe.output.empty() ? "launchctl print failed" : probe.output));
        }

        auto bootout_launchd_job(std::string_view label, bool user_scope) -> std::expected<bool, std::string> {
            auto loaded = probe_launchd_job_output(label, user_scope);
            if (!loaded) return std::unexpected(loaded.error());
            if (!*loaded) return false;
            auto target = launchd_target(label, user_scope);
            auto res = run_service_cmd_capture(
                (char const* const[]){"launchctl", "bootout", target.c_str(), nullptr}, true, true);
            if (!res.spawned || res.exit_code == 127)
                return std::unexpected(std::format("failed invoking launchctl bootout for job {}", label));
            if (res.exit_code != 0 && !launchd_job_absent(res)) {
                auto check = run_service_cmd_capture(
                    (char const* const[]){"launchctl", "print", target.c_str(), nullptr}, true, true);
                if (!launchd_job_absent(check))
                    return std::unexpected(std::format("failed to bootout launchd job {} (exit {}): {}", label,
                        res.exit_code, res.output.empty() ? "launchctl bootout failed" : res.output));
            }
            return true;
        }

        auto bootstrap_launchd_job(std::string const& domain, std::filesystem::path const& plist_path)
            -> std::expected<void, std::string> {
            auto pstr = plist_path.string();
            auto res = run_service_cmd_capture(
                (char const* const[]){"launchctl", "bootstrap", domain.c_str(), pstr.c_str(), nullptr}, true, true);
            if (!res.spawned || res.exit_code == 127)
                return std::unexpected(std::format("failed invoking launchctl bootstrap for '{}'", pstr));
            if (res.exit_code != 0)
                return std::unexpected(std::format("failed to bootstrap launchd plist '{}' (exit {}): {}", pstr,
                    res.exit_code, res.output.empty() ? "launchctl bootstrap failed" : res.output));
            return {};
        }
    }

    auto install_service(ServiceSpec const& spec, std::string const& output_dir_override, bool dry_run)
        -> std::expected<std::string, std::string> {
        auto rendered = render_launchd_plist(spec);
        auto label = launchd_service_label(spec.name);
        auto filename = std::format("{}.plist", label);
        if (!rendered) return std::unexpected(rendered.error());
        if (dry_run) return *rendered;
        std::filesystem::path dest = output_dir_override.empty()
            ? std::filesystem::path(default_unit_path(spec))
            : (std::filesystem::path(output_dir_override) / filename);
        auto prev_res = validate_existing_launchd_plist(dest, label, true);
        if (!prev_res) return std::unexpected(prev_res.error());
        bool const had_dest = prev_res->has_value();
        std::string prev_dest = had_dest ? std::move(**prev_res) : std::string{};
        auto rollback_dest = [&]() -> std::string {
            if (had_dest) {
                auto ok = write_service_file_posix(dest, prev_dest);
                return ok ? std::string{} : ("rollback restore: " + ok.error());
            }
            std::error_code rm_ec;
            (void)std::filesystem::remove(dest, rm_ec);
            return (rm_ec && rm_ec != std::errc::no_such_file_or_directory)
                ? std::format("rollback remove '{}': {}", dest.string(), rm_ec.message()) : std::string{};
        };
        if (!output_dir_override.empty()) {
            if (auto ok = write_service_file_posix(dest, *rendered); !ok) {
                auto rb = rollback_dest();
                return std::unexpected(rb.empty() ? ok.error() : std::format("{}; {}", ok.error(), rb));
            }
            return dest.string();
        }
        auto canonical_loaded = probe_launchd_job_output(label, spec.user_scope);
        if (!canonical_loaded) return std::unexpected(canonical_loaded.error());
        if (*canonical_loaded && !had_dest)
            return std::unexpected(std::format("loaded launchd job {} has no valid restore plist at '{}'", label, dest.string()));
        auto domain = spec.user_scope ? std::format("gui/{}", ::getuid()) : std::string("system");
        auto fail_with = [&](std::string err, bool undo_dest, bool restore_canonical)
            -> std::expected<std::string, std::string> {
            bool dest_ok = true;
            if (undo_dest) if (auto rb = rollback_dest(); !rb.empty()) { err += "; " + rb; dest_ok = false; }
            if (dest_ok && restore_canonical && had_dest)
                if (auto ok = bootstrap_launchd_job(domain, dest); !ok) err += "; rollback canonical: " + ok.error();
            return std::unexpected(std::move(err));
        };
        bool canonical_was_loaded = false;
        if (*canonical_loaded) {
            auto stopped = bootout_launchd_job(label, spec.user_scope);
            if (!stopped) return fail_with(stopped.error(), false, false);
            canonical_was_loaded = *stopped;
        }
        if (auto ok = write_service_file_posix(dest, *rendered); !ok)
            return fail_with(ok.error(), true, canonical_was_loaded);
        if (auto booted = bootstrap_launchd_job(domain, dest); !booted)
            return fail_with(booted.error(), true, canonical_was_loaded);
        return dest.string();
    }

    auto uninstall_service(std::string const& name, bool user_scope, bool dry_run,
        std::string const& output_dir_override) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (dry_run) return {};
        auto label = launchd_service_label(name);
        auto path = std::filesystem::path(launchd_plist_path(label, user_scope, output_dir_override));
        if (auto ok = validate_existing_launchd_plist(path, label, true); !ok) return std::unexpected(ok.error());
        if (output_dir_override.empty())
            if (auto stopped = bootout_launchd_job(label, user_scope); !stopped) return std::unexpected(stopped.error());
        std::error_code rm_ec;
        (void)std::filesystem::remove(path, rm_ec);
        if (rm_ec && rm_ec != std::errc::no_such_file_or_directory)
            return std::unexpected(std::format("failed removing launchd plist '{}': {}", path.string(), rm_ec.message()));
        return {};
    }

    auto control_service(std::string const& name, std::string_view action, bool user_scope)
        -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (action != "start" && action != "stop" && action != "restart")
            return std::unexpected("unsupported service action");
        auto label = launchd_service_label(name);
        auto plist_path = launchd_plist_path(label, user_scope);
        if (action == "start") {
            if (auto ok = validate_existing_launchd_plist(plist_path, label, false); !ok)
                return std::unexpected(ok.error());
        }
        auto dom = user_scope ? std::format("gui/{}", ::getuid()) : std::string("system");
        auto svc = std::format("{}/{}", dom, label);
        if (action == "restart")
            return run_service_cmd((char const* const[]){"launchctl", "kickstart", "-k", svc.c_str(), nullptr})
                ? std::expected<void, std::string>{} : std::unexpected("launchctl kickstart failed");
        if (action == "start")
            return run_service_cmd((char const* const[]){"launchctl", "bootstrap", dom.c_str(), plist_path.c_str(), nullptr})
                ? std::expected<void, std::string>{} : std::unexpected("launchctl operation failed");
        return run_service_cmd((char const* const[]){"launchctl", "bootout", svc.c_str(), nullptr})
            ? std::expected<void, std::string>{} : std::unexpected("launchctl operation failed");
    }

    auto query_service_status(std::string const& name, bool user_scope) -> ServiceStatus {
        ServiceStatus st{.unit_path = default_unit_path({.name = name, .user_scope = user_scope})};
        st.backend = "launchd";
        if (!validate_service_spec({.name = name, .user_scope = user_scope}, false)) return st;
        auto label = launchd_service_label(name);
        auto plist_path = launchd_plist_path(label, user_scope);
        std::error_code ec;
        bool const plist_exists = std::filesystem::exists(plist_path, ec);
        auto out = probe_launchd_job_output(label, user_scope);
        if (out && *out) {
            st.installed = true;
            st.state = ServiceState::running;
            st.unit_path = plist_exists ? plist_path : std::string{};
        } else if (plist_exists) {
            st.installed = true;
            st.state = ServiceState::stopped;
            st.unit_path = plist_path;
        } else {
            st.installed = false;
            st.state = ServiceState::not_installed;
            st.unit_path = plist_path;
        }
        return st;
    }
}
