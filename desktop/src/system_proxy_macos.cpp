module;

#include <cerrno>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.system_proxy;

import std;

namespace desktop {
    namespace {
        auto trim_output(std::string& s, bool strip_single_quotes) -> void {
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            if (strip_single_quotes && s.size() >= 2 && s.front() == '\'' && s.back() == '\'') s = s.substr(1, s.size() - 2);
        }

        auto run_tool_capture(char const* program, char const* const argv[], std::string* out = nullptr,
                              bool strip_quotes = true) -> bool {
            int pipefd[2]{-1, -1};
            if (out) {
                if (::pipe(pipefd) != 0) return false;
                (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
                (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
            }
            pid_t pid = ::fork();
            if (pid < 0) {
                if (out) { ::close(pipefd[0]); ::close(pipefd[1]); }
                return false;
            }
            if (pid == 0) {
                int devnull = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
                if (devnull >= 0) {
                    (void)::dup2(devnull, STDERR_FILENO);
                    if (!out) (void)::dup2(devnull, STDOUT_FILENO);
                }
                if (out) {
                    ::close(pipefd[0]);
                    if (pipefd[1] == STDOUT_FILENO) (void)::fcntl(pipefd[1], F_SETFD, 0);
                    else (void)::dup2(pipefd[1], STDOUT_FILENO);
                }
                ::execvp(program, const_cast<char* const*>(argv));
                ::_exit(127);
            }
            if (out) {
                ::close(pipefd[1]);
                out->clear();
                char buf[256];
                for (;;) {
                    auto n = ::read(pipefd[0], buf, sizeof(buf));
                    if (n < 0 && errno == EINTR) continue;
                    if (n <= 0) break;
                    out->append(buf, static_cast<std::size_t>(n));
                }
                ::close(pipefd[0]);
                trim_output(*out, strip_quotes);
            }
            int status = 0;
            pid_t r = 0;
            do { r = ::waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);
            return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }

        auto primary_macos_service() -> std::string {
            std::string list;
            char const* argv[] = {"networksetup", "-listallnetworkservices", nullptr};
            if (!run_tool_capture("networksetup", argv, &list, false)) return {};
            std::string fallback;
            std::size_t pos = 0;
            while (pos < list.size()) {
                auto nl = list.find('\n', pos);
                auto line = nl == std::string::npos ? list.substr(pos) : list.substr(pos, nl - pos);
                pos = nl == std::string::npos ? list.size() : nl + 1;
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || line.starts_with("An asterisk") || line.front() == '*') continue;
                if (line == "Wi-Fi" || line == "Ethernet") return line;
                if (fallback.empty()) fallback = std::move(line);
            }
            return fallback;
        }

        auto parse_kv_line(std::string_view text, std::string_view key) -> std::string {
            std::size_t pos = 0;
            while (pos < text.size()) {
                auto nl = text.find('\n', pos);
                auto line = nl == std::string_view::npos ? text.substr(pos) : text.substr(pos, nl - pos);
                pos = nl == std::string_view::npos ? text.size() : nl + 1;
                if (line.starts_with(key)) {
                    auto val = line.substr(key.size());
                    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
                    while (!val.empty() && (val.back() == '\r' || val.back() == ' ')) val.remove_suffix(1);
                    return std::string(val);
                }
            }
            return {};
        }
    }

    auto SystemProxyController::supported() noexcept -> bool {
        return !primary_macos_service().empty();
    }

    auto SystemProxyController::enable(this SystemProxyController& self, std::string const& host, std::uint16_t port) -> bool {
        if (self.diagnostic_mode_) return false;
        if (self.service_name_.empty()) self.service_name_ = primary_macos_service();
        if (self.service_name_.empty()) return false;
        if (!self.saved_) {
            SystemProxySnapshot snap{};
            std::string web_out, sweb_out;
            char const* gweb[] = {"networksetup", "-getwebproxy", self.service_name_.c_str(), nullptr};
            char const* gsweb[] = {"networksetup", "-getsecurewebproxy", self.service_name_.c_str(), nullptr};
            if (!run_tool_capture("networksetup", gweb, &web_out, false)) return false;
            (void)run_tool_capture("networksetup", gsweb, &sweb_out, false);
            snap.mode = parse_kv_line(web_out, "Enabled:");
            snap.http_host = parse_kv_line(web_out, "Server:");
            snap.http_port = parse_kv_line(web_out, "Port:");
            snap.server = parse_kv_line(sweb_out, "Enabled:");
            snap.https_host = parse_kv_line(sweb_out, "Server:");
            snap.https_port = parse_kv_line(sweb_out, "Port:");
            self.saved_ = std::move(snap);
        }
        auto port_str = std::to_string(port);
        char const* sweb[] = {"networksetup", "-setwebproxy", self.service_name_.c_str(), host.c_str(), port_str.c_str(), nullptr};
        char const* ssweb[] = {"networksetup", "-setsecurewebproxy", self.service_name_.c_str(), host.c_str(), port_str.c_str(), nullptr};
        char const* on1[] = {"networksetup", "-setwebproxystate", self.service_name_.c_str(), "on", nullptr};
        char const* on2[] = {"networksetup", "-setsecurewebproxystate", self.service_name_.c_str(), "on", nullptr};
        bool ok = run_tool_capture("networksetup", sweb) && run_tool_capture("networksetup", ssweb) &&
            run_tool_capture("networksetup", on1) && run_tool_capture("networksetup", on2);
        if (ok) self.active_ = true;
        return ok;
    }

    auto SystemProxyController::restore(this SystemProxyController& self) -> bool {
        if (!self.active_ || self.service_name_.empty()) return true;
        bool ok = true;
        if (self.saved_) {
            char const* wstate = self.saved_->mode == "Yes" ? "on" : "off";
            char const* sstate = self.saved_->server == "Yes" ? "on" : "off";
            if (!self.saved_->http_host.empty() && !self.saved_->http_port.empty()) {
                char const* a[] = {"networksetup", "-setwebproxy", self.service_name_.c_str(),
                    self.saved_->http_host.c_str(), self.saved_->http_port.c_str(), nullptr};
                ok = run_tool_capture("networksetup", a) && ok;
            }
            if (!self.saved_->https_host.empty() && !self.saved_->https_port.empty()) {
                char const* a[] = {"networksetup", "-setsecurewebproxy", self.service_name_.c_str(),
                    self.saved_->https_host.c_str(), self.saved_->https_port.c_str(), nullptr};
                ok = run_tool_capture("networksetup", a) && ok;
            }
            char const* off1[] = {"networksetup", "-setwebproxystate", self.service_name_.c_str(), wstate, nullptr};
            char const* off2[] = {"networksetup", "-setsecurewebproxystate", self.service_name_.c_str(), sstate, nullptr};
            ok = run_tool_capture("networksetup", off1) && run_tool_capture("networksetup", off2) && ok;
            self.saved_.reset();
        } else {
            char const* off1[] = {"networksetup", "-setwebproxystate", self.service_name_.c_str(), "off", nullptr};
            char const* off2[] = {"networksetup", "-setsecurewebproxystate", self.service_name_.c_str(), "off", nullptr};
            ok = run_tool_capture("networksetup", off1) && run_tool_capture("networksetup", off2);
        }
        self.active_ = false;
        return ok;
    }
}
