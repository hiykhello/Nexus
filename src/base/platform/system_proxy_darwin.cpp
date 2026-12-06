module platform.system_proxy;
import std;

namespace platform {
    namespace {
        using system_proxy_detail::run_proxy_cmd_capture;

        std::mutex g_proxy_mu;

        auto primary_macos_service() -> std::string {
            std::string list;
            char const* argv[] = {"networksetup", "-listallnetworkservices", nullptr};
            if (!run_proxy_cmd_capture("networksetup", argv, &list, false)) return {};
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

        auto kv_value(std::string_view text, std::string_view key) -> std::string {
            std::size_t pos = 0;
            while (pos < text.size()) {
                auto nl = text.find('\n', pos);
                auto line = nl == std::string_view::npos ? text.substr(pos) : text.substr(pos, nl - pos);
                pos = nl == std::string_view::npos ? text.size() : nl + 1;
                if (line.starts_with(key)) {
                    auto v = line.substr(key.size());
                    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                    while (!v.empty() && (v.back() == '\r' || v.back() == ' ')) v.remove_suffix(1);
                    return std::string(v);
                }
            }
            return {};
        }

        struct MacSnap {
            bool valid = false, web_on = false, sec_on = false, socks_on = false, pac_on = false;
            std::string svc, web_h, web_p, sec_h, sec_p, socks_h, socks_p, pac_url;
        } g_mac_snap;

        struct MacProxyKind {
            char const* get;
            char const* set;
            char const* st;
            bool MacSnap::* on;
            std::string MacSnap::* h;
            std::string MacSnap::* p;
        };

        constexpr std::array<MacProxyKind, 3> kMacKinds{{
            {"-getwebproxy", "-setwebproxy", "-setwebproxystate", &MacSnap::web_on, &MacSnap::web_h, &MacSnap::web_p},
            {"-getsecurewebproxy", "-setsecurewebproxy", "-setsecurewebproxystate", &MacSnap::sec_on, &MacSnap::sec_h, &MacSnap::sec_p},
            {"-getsocksfirewallproxy", "-setsocksfirewallproxy", "-setsocksfirewallproxystate", &MacSnap::socks_on, &MacSnap::socks_h, &MacSnap::socks_p},
        }};

        auto capture_mac_snap(std::string const& svc) -> void {
            if (g_mac_snap.valid) return;
            g_mac_snap = {.valid = true, .svc = svc};
            std::string out;
            for (auto const& k : kMacKinds) {
                if (run_proxy_cmd_capture("networksetup",
                        (char const* const[]){"networksetup", k.get, svc.c_str(), nullptr}, &out, false)) {
                    g_mac_snap.*(k.on) = kv_value(out, "Enabled:") == "Yes";
                    g_mac_snap.*(k.h) = kv_value(out, "Server:");
                    g_mac_snap.*(k.p) = kv_value(out, "Port:");
                }
            }
            if (run_proxy_cmd_capture("networksetup",
                    (char const* const[]){"networksetup", "-getautoproxyurl", svc.c_str(), nullptr}, &out, false)) {
                g_mac_snap.pac_on = kv_value(out, "Enabled:") == "Yes";
                g_mac_snap.pac_url = kv_value(out, "URL:");
            }
        }
    }

    auto query_system_proxy() -> SystemProxyStatus {
        SystemProxyStatus status;
        status.backend = "networksetup";
        auto svc = primary_macos_service();
        if (svc.empty()) return status;
        status.supported = true;
        std::string w, s;
        char const* gw[] = {"networksetup", "-getwebproxy", svc.c_str(), nullptr};
        char const* gs[] = {"networksetup", "-getsocksfirewallproxy", svc.c_str(), nullptr};
        if (run_proxy_cmd_capture("networksetup", gw, &w, false)) {
            if (kv_value(w, "Enabled:") == "Yes") status.enabled = true;
            status.http_host = kv_value(w, "Server:");
            unsigned p = 0;
            auto ps = kv_value(w, "Port:");
            if (std::from_chars(ps.data(), ps.data() + ps.size(), p).ec == std::errc{})
                status.http_port = static_cast<std::uint16_t>(p);
        }
        if (run_proxy_cmd_capture("networksetup", gs, &s, false)) {
            if (kv_value(s, "Enabled:") == "Yes") status.enabled = true;
            status.socks_host = kv_value(s, "Server:");
            unsigned p = 0;
            auto ps = kv_value(s, "Port:");
            if (std::from_chars(ps.data(), ps.data() + ps.size(), p).ec == std::errc{})
                status.socks_port = static_cast<std::uint16_t>(p);
        }
        return status;
    }

    auto enable_system_proxy(SystemProxyConfig const& cfg) -> std::expected<void, std::string> {
        if (auto ok = validate_system_proxy_config(cfg); !ok) return ok;
        std::lock_guard lock(g_proxy_mu);
        auto svc = primary_macos_service();
        if (svc.empty()) return std::unexpected("no active macOS network service found");
        capture_mac_snap(svc);
        if (!cfg.pac_url.empty()) {
            char const* set_pac[] = {"networksetup", "-setautoproxyurl", svc.c_str(), cfg.pac_url.c_str(), nullptr};
            char const* on_pac[] = {"networksetup", "-setautoproxystate", svc.c_str(), "on", nullptr};
            if (!run_proxy_cmd_capture("networksetup", set_pac) || !run_proxy_cmd_capture("networksetup", on_pac))
                return std::unexpected("failed configuring macOS PAC proxy");
        }
        if (cfg.http_port != 0) {
            auto ps = std::to_string(cfg.http_port);
            for (std::size_t i = 0; i < 2; ++i)
                if (!run_proxy_cmd_capture("networksetup",
                        (char const* const[]){"networksetup", kMacKinds[i].set, svc.c_str(), cfg.host.c_str(), ps.c_str(), nullptr}) ||
                    !run_proxy_cmd_capture("networksetup",
                        (char const* const[]){"networksetup", kMacKinds[i].st, svc.c_str(), "on", nullptr}))
                    return std::unexpected("failed configuring macOS HTTP/HTTPS proxy");
        }
        if (cfg.socks_port != 0) {
            auto ps = std::to_string(cfg.socks_port);
            if (!run_proxy_cmd_capture("networksetup",
                    (char const* const[]){"networksetup", kMacKinds[2].set, svc.c_str(), cfg.host.c_str(), ps.c_str(), nullptr}) ||
                !run_proxy_cmd_capture("networksetup",
                    (char const* const[]){"networksetup", kMacKinds[2].st, svc.c_str(), "on", nullptr}))
                return std::unexpected("failed configuring macOS SOCKS proxy");
        }
        auto bypass = cfg.bypass.empty() ? default_bypass_list() : cfg.bypass;
        std::vector<char const*> bp{"networksetup", "-setproxybypassdomains", svc.c_str()};
        for (auto const& b : bypass) bp.push_back(b.c_str());
        bp.push_back(nullptr);
        (void)run_proxy_cmd_capture("networksetup", bp.data());
        return {};
    }

    auto disable_system_proxy() -> std::expected<void, std::string> {
        std::lock_guard lock(g_proxy_mu);
        auto svc = g_mac_snap.valid ? g_mac_snap.svc : primary_macos_service();
        if (svc.empty()) return std::unexpected("no active macOS network service found");
        if (g_mac_snap.valid) {
            for (auto const& k : kMacKinds) {
                auto const& h = g_mac_snap.*(k.h);
                auto const& p = g_mac_snap.*(k.p);
                if (!h.empty() && !p.empty())
                    (void)run_proxy_cmd_capture("networksetup",
                        (char const* const[]){"networksetup", k.set, svc.c_str(), h.c_str(), p.c_str(), nullptr});
                (void)run_proxy_cmd_capture("networksetup",
                    (char const* const[]){"networksetup", k.st, svc.c_str(), (g_mac_snap.*(k.on)) ? "on" : "off", nullptr});
            }
            if (!g_mac_snap.pac_url.empty())
                (void)run_proxy_cmd_capture("networksetup",
                    (char const* const[]){"networksetup", "-setautoproxyurl", svc.c_str(), g_mac_snap.pac_url.c_str(), nullptr});
            (void)run_proxy_cmd_capture("networksetup",
                (char const* const[]){"networksetup", "-setautoproxystate", svc.c_str(), g_mac_snap.pac_on ? "on" : "off", nullptr});
            g_mac_snap = {};
            return {};
        }
        for (char const* flag : {"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate", "-setautoproxystate"}) {
            char const* a[] = {"networksetup", flag, svc.c_str(), "off", nullptr};
            (void)run_proxy_cmd_capture("networksetup", a);
        }
        return {};
    }
}
