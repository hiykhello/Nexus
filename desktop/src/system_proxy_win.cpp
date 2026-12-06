module;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wininet.h>

module desktop.system_proxy;

import std;

namespace desktop {
    namespace {
        constexpr wchar_t const* kInetKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

        auto read_reg_str(HKEY key, wchar_t const* name) -> std::string {
            wchar_t buf[1024]{};
            DWORD bytes = sizeof(buf), type = 0;
            if (::RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &bytes) != ERROR_SUCCESS ||
                type != REG_SZ) return {};
            int len = ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
            if (len <= 1) return {};
            std::string out(static_cast<std::size_t>(len - 1), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, out.data(), len - 1, nullptr, nullptr);
            return out;
        }

        auto write_reg_str(HKEY key, wchar_t const* name, std::string const& value) -> bool {
            int len = ::MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
            std::wstring wide(static_cast<std::size_t>(len), L'\0');
            if (len > 0) ::MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), wide.data(), len);
            auto bytes = static_cast<DWORD>((wide.size() + 1) * sizeof(wchar_t));
            return ::RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<BYTE const*>(wide.c_str()), bytes) == ERROR_SUCCESS;
        }

        auto notify_wininet() -> void {
            ::InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
            ::InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
        }
    }

    auto SystemProxyController::supported() noexcept -> bool { return true; }

    auto SystemProxyController::enable(this SystemProxyController& self, std::string const& host, std::uint16_t port) -> bool {
        if (self.diagnostic_mode_) return false;
        HKEY key = nullptr;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS) return false;
        if (!self.saved_) {
            SystemProxySnapshot snap{};
            DWORD enabled = 0, size = sizeof(enabled);
            if (::RegQueryValueExW(key, L"ProxyEnable", nullptr, nullptr, reinterpret_cast<LPBYTE>(&enabled), &size) == ERROR_SUCCESS)
                snap.enabled = enabled != 0;
            snap.server = read_reg_str(key, L"ProxyServer");
            snap.bypass_list = read_reg_str(key, L"ProxyOverride");
            snap.pac_url = read_reg_str(key, L"AutoConfigURL");
            self.saved_ = std::move(snap);
        }
        DWORD on = 1;
        std::string server = (host.contains(':') && !host.starts_with('['))
            ? std::format("[{}]:{}", host, port)
            : std::format("{}:{}", host, port);
        std::string bypass = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";
        ::RegDeleteValueW(key, L"AutoConfigURL");
        bool ok = write_reg_str(key, L"ProxyServer", server) && write_reg_str(key, L"ProxyOverride", bypass) &&
            ::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<BYTE const*>(&on), sizeof(on)) == ERROR_SUCCESS;
        ::RegCloseKey(key);
        if (ok) { notify_wininet(); self.active_ = true; }
        return ok;
    }

    auto SystemProxyController::restore(this SystemProxyController& self) -> bool {
        if (!self.active_ || !self.saved_) return true;
        HKEY key = nullptr;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_WRITE, &key) != ERROR_SUCCESS) return false;
        DWORD flag = self.saved_->enabled ? 1u : 0u;
        (void)::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<BYTE const*>(&flag), sizeof(flag));
        if (self.saved_->server.empty()) ::RegDeleteValueW(key, L"ProxyServer");
        else (void)write_reg_str(key, L"ProxyServer", self.saved_->server);
        if (self.saved_->bypass_list.empty()) ::RegDeleteValueW(key, L"ProxyOverride");
        else (void)write_reg_str(key, L"ProxyOverride", self.saved_->bypass_list);
        if (!self.saved_->pac_url.empty()) (void)write_reg_str(key, L"AutoConfigURL", self.saved_->pac_url);
        ::RegCloseKey(key);
        notify_wininet();
        self.active_ = false;
        self.saved_.reset();
        return true;
    }
}
