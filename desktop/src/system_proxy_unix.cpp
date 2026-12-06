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

        auto detect_kde_tools(std::string& kread, std::string& kwrite) -> bool {
            char const* probe6[] = {"kreadconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", nullptr};
            std::string out;
            if (run_tool_capture("kreadconfig6", probe6, &out, false)) {
                char const* wprobe6[] = {"which", "kwriteconfig6", nullptr};
                if (run_tool_capture("which", wprobe6, &out, false)) {
                    kread = "kreadconfig6"; kwrite = "kwriteconfig6"; return true;
                }
            }
            char const* probe5[] = {"kreadconfig5", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", nullptr};
            if (run_tool_capture("kreadconfig5", probe5, &out, false)) {
                char const* wprobe5[] = {"which", "kwriteconfig5", nullptr};
                if (run_tool_capture("which", wprobe5, &out, false)) {
                    kread = "kreadconfig5"; kwrite = "kwriteconfig5"; return true;
                }
            }
            return false;
        }

        auto prefers_kde() -> bool {
            char const* desk = std::getenv("XDG_CURRENT_DESKTOP");
            if (!desk) return false;
            std::string up(desk);
            for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            return up.contains("KDE");
        }
    }

    auto SystemProxyController::supported() noexcept -> bool {
        std::string kr, kw;
        if (prefers_kde() && detect_kde_tools(kr, kw)) return true;
        char const* argv[] = {"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr};
        if (run_tool_capture("gsettings", argv)) return true;
        return detect_kde_tools(kr, kw);
    }

    auto SystemProxyController::enable(this SystemProxyController& self, std::string const& host, std::uint16_t port) -> bool {
        if (self.diagnostic_mode_) return false;
        if (self.kde_write_.empty()) {
            char const* gprobe[] = {"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr};
            if (prefers_kde() || !run_tool_capture("gsettings", gprobe)) {
                (void)detect_kde_tools(self.kde_read_, self.kde_write_);
            }
        }
        if (!self.kde_write_.empty()) {
            auto const* kr = self.kde_read_.c_str();
            auto const* kw = self.kde_write_.c_str();
            if (!self.saved_) {
                SystemProxySnapshot snap{};
                char const* gtype[] = {kr, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", nullptr};
                char const* ghttp[] = {kr, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", nullptr};
                char const* ghttps[] = {kr, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", nullptr};
                (void)run_tool_capture(kr, gtype, &snap.mode, false);
                (void)run_tool_capture(kr, ghttp, &snap.http_host, false);
                (void)run_tool_capture(kr, ghttps, &snap.https_host, false);
                self.saved_ = std::move(snap);
            }
            auto proxy_url = (host.contains(':') && !host.starts_with('['))
                ? std::format("http://[{}]:{}", host, port)
                : std::format("http://{}:{}", host, port);
            char const* shttp[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", proxy_url.c_str(), nullptr};
            char const* shttps[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", proxy_url.c_str(), nullptr};
            char const* stype[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1", nullptr};
            char const* reparse[] = {"dbus-send", "--type=signal", "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:", nullptr};
            bool ok = run_tool_capture(kw, shttp) && run_tool_capture(kw, shttps) && run_tool_capture(kw, stype);
            (void)run_tool_capture("dbus-send", reparse);
            if (ok) self.active_ = true;
            return ok;
        }
        if (!self.saved_) {
            SystemProxySnapshot snap{};
            char const* get_mode[] = {"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr};
            char const* get_hhost[] = {"gsettings", "get", "org.gnome.system.proxy.http", "host", nullptr};
            char const* get_hport[] = {"gsettings", "get", "org.gnome.system.proxy.http", "port", nullptr};
            char const* get_shost[] = {"gsettings", "get", "org.gnome.system.proxy.https", "host", nullptr};
            char const* get_sport[] = {"gsettings", "get", "org.gnome.system.proxy.https", "port", nullptr};
            if (!run_tool_capture("gsettings", get_mode, &snap.mode)) return false;
            (void)run_tool_capture("gsettings", get_hhost, &snap.http_host);
            (void)run_tool_capture("gsettings", get_hport, &snap.http_port);
            (void)run_tool_capture("gsettings", get_shost, &snap.https_host);
            (void)run_tool_capture("gsettings", get_sport, &snap.https_port);
            self.saved_ = std::move(snap);
        }
        auto port_str = std::to_string(port);
        char const* set_host[] = {"gsettings", "set", "org.gnome.system.proxy.http", "host", host.c_str(), nullptr};
        char const* set_port[] = {"gsettings", "set", "org.gnome.system.proxy.http", "port", port_str.c_str(), nullptr};
        char const* set_shost[] = {"gsettings", "set", "org.gnome.system.proxy.https", "host", host.c_str(), nullptr};
        char const* set_sport[] = {"gsettings", "set", "org.gnome.system.proxy.https", "port", port_str.c_str(), nullptr};
        char const* set_mode[] = {"gsettings", "set", "org.gnome.system.proxy", "mode", "manual", nullptr};
        bool ok = run_tool_capture("gsettings", set_host) && run_tool_capture("gsettings", set_port) &&
            run_tool_capture("gsettings", set_shost) && run_tool_capture("gsettings", set_sport) && run_tool_capture("gsettings", set_mode);
        if (ok) self.active_ = true;
        return ok;
    }

    auto SystemProxyController::restore(this SystemProxyController& self) -> bool {
        if (!self.active_) return true;
        bool ok = true;
        if (!self.kde_write_.empty()) {
            auto const* kw = self.kde_write_.c_str();
            if (self.saved_) {
                auto const& mode = self.saved_->mode.empty() ? std::string("0") : self.saved_->mode;
                char const* shttp[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", self.saved_->http_host.c_str(), nullptr};
                char const* shttps[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", self.saved_->https_host.c_str(), nullptr};
                char const* stype[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", mode.c_str(), nullptr};
                ok = run_tool_capture(kw, shttp) && run_tool_capture(kw, shttps) && run_tool_capture(kw, stype);
                self.saved_.reset();
            } else {
                char const* stype[] = {kw, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0", nullptr};
                ok = run_tool_capture(kw, stype);
            }
            char const* reparse[] = {"dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:", nullptr};
            (void)run_tool_capture("dbus-send", reparse);
            self.active_ = false;
            return ok;
        }
        if (self.saved_) {
            { char const* a[] = {"gsettings", "set", "org.gnome.system.proxy.http", "host", self.saved_->http_host.c_str(), nullptr}; ok = run_tool_capture("gsettings", a) && ok; }
            if (!self.saved_->http_port.empty()) { char const* a[] = {"gsettings", "set", "org.gnome.system.proxy.http", "port", self.saved_->http_port.c_str(), nullptr}; ok = run_tool_capture("gsettings", a) && ok; }
            { char const* a[] = {"gsettings", "set", "org.gnome.system.proxy.https", "host", self.saved_->https_host.c_str(), nullptr}; ok = run_tool_capture("gsettings", a) && ok; }
            if (!self.saved_->https_port.empty()) { char const* a[] = {"gsettings", "set", "org.gnome.system.proxy.https", "port", self.saved_->https_port.c_str(), nullptr}; ok = run_tool_capture("gsettings", a) && ok; }
            auto const& mode = self.saved_->mode.empty() ? std::string("none") : self.saved_->mode;
            char const* m[] = {"gsettings", "set", "org.gnome.system.proxy", "mode", mode.c_str(), nullptr};
            ok = run_tool_capture("gsettings", m) && ok;
            self.saved_.reset();
        } else {
            char const* argv[] = {"gsettings", "set", "org.gnome.system.proxy", "mode", "none", nullptr};
            ok = run_tool_capture("gsettings", argv);
        }
        self.active_ = false;
        return ok;
    }
}
