module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wininet.h>

module desktop.workspace_sync;

import std;

#include "webdav_http_detail.hpp"

namespace desktop::webdav_detail {
    namespace {
        auto utf8_to_wide(std::string_view s) -> std::wstring {
            if (s.empty()) return {};
            int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
            if (n <= 0) return {};
            std::wstring out(static_cast<std::size_t>(n), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
            return out;
        }

        auto wide_to_utf8(std::wstring_view w) -> std::string {
            if (w.empty()) return {};
            int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
            if (n <= 0) return {};
            std::string out(static_cast<std::size_t>(n), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
            return out;
        }
    }

    auto execute_http(
        ParsedDavUrl const& u, std::string_view method, std::string_view,
        std::string_view username, std::string_view password,
        std::span<std::pair<std::string, std::string> const> extra_headers,
        std::string_view body) -> WebDavResponse {
        WebDavResponse res{};
        DWORD open_type = u.is_https ? INTERNET_OPEN_TYPE_PRECONFIG : INTERNET_OPEN_TYPE_DIRECT;
        HINTERNET hInet = ::InternetOpenW(L"NexusDesktop/1.0", open_type, nullptr, nullptr, 0);
        if (!hInet) { res.error = "InternetOpenW failed"; return res; }
        DWORD to_ms = 15000;
        (void)::InternetSetOptionW(hInet, INTERNET_OPTION_CONNECT_TIMEOUT, &to_ms, sizeof(to_ms));
        (void)::InternetSetOptionW(hInet, INTERNET_OPTION_RECEIVE_TIMEOUT, &to_ms, sizeof(to_ms));
        (void)::InternetSetOptionW(hInet, INTERNET_OPTION_SEND_TIMEOUT, &to_ms, sizeof(to_ms));
        auto host_w = utf8_to_wide(u.host);
        HINTERNET hConn = ::InternetConnectW(hInet, host_w.c_str(), u.port, nullptr, nullptr, INTERNET_SERVICE_HTTP, 0, 0);
        if (!hConn) { ::InternetCloseHandle(hInet); res.error = "InternetConnectW failed"; return res; }
        DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_COOKIES | INTERNET_FLAG_NO_AUTO_REDIRECT;
        if (u.is_https) flags |= INTERNET_FLAG_SECURE;
        auto verb_w = utf8_to_wide(method);
        auto path_w = utf8_to_wide(u.path);
        HINTERNET hReq = ::HttpOpenRequestW(hConn, verb_w.c_str(), path_w.c_str(), nullptr, nullptr, nullptr, flags, 0);
        if (!hReq) { ::InternetCloseHandle(hConn); ::InternetCloseHandle(hInet); res.error = "HttpOpenRequestW failed"; return res; }

        auto add_one_header = [&](std::string const& line) -> bool {
            auto hw = utf8_to_wide(line + "\r\n");
            return ::HttpAddRequestHeadersW(hReq, hw.c_str(), static_cast<DWORD>(hw.size()),
                                            HTTP_ADDREQ_FLAG_ADD | HTTP_ADDREQ_FLAG_REPLACE) != FALSE;
        };
        if (!username.empty() || !password.empty()) {
            std::string creds = std::string(username) + ":" + std::string(password);
            std::string auth_hdr = "Authorization: Basic " + base64_encode(creds);
            for (volatile char& ch : creds) ch = '\0';
            bool ok_auth = add_one_header(auth_hdr);
            for (volatile char& ch : auth_hdr) ch = '\0';
            if (!ok_auth) {
                res.error = std::format("HttpAddRequestHeadersW failed ({})", ::GetLastError());
                ::InternetCloseHandle(hReq);
                ::InternetCloseHandle(hConn);
                ::InternetCloseHandle(hInet);
                return res;
            }
        }
        for (auto const& [k, v] : extra_headers) {
            if (!add_one_header(k + ": " + v)) {
                res.error = std::format("HttpAddRequestHeadersW failed ({})", ::GetLastError());
                ::InternetCloseHandle(hReq);
                ::InternetCloseHandle(hConn);
                ::InternetCloseHandle(hInet);
                return res;
            }
        }
        BOOL sent = ::HttpSendRequestW(
            hReq, nullptr, 0, body.empty() ? nullptr : const_cast<char*>(body.data()), static_cast<DWORD>(body.size()));
        if (!sent) {
            res.error = std::format("HttpSendRequestW failed ({})", ::GetLastError());
            ::InternetCloseHandle(hReq);
            ::InternetCloseHandle(hConn);
            ::InternetCloseHandle(hInet);
            return res;
        }
        DWORD status = 0, status_sz = sizeof(status);
        if (::HttpQueryInfoW(hReq, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &status_sz, nullptr)) {
            res.status_code = static_cast<int>(status);
            res.transport_ok = true;
        }
        wchar_t etag_buf[512]{};
        DWORD etag_sz = sizeof(etag_buf);
        if (::HttpQueryInfoW(hReq, HTTP_QUERY_ETAG, etag_buf, &etag_sz, nullptr)) {
            res.etag = wide_to_utf8(std::wstring_view(etag_buf, etag_sz / sizeof(wchar_t)));
        }
        if (method != "HEAD" && res.transport_ok) {
            char buf[4096];
            for (;;) {
                DWORD rd = 0;
                if (!::InternetReadFile(hReq, buf, sizeof(buf), &rd)) {
                    res.transport_ok = false;
                    res.body.clear();
                    res.error = std::format("InternetReadFile failed ({})", ::GetLastError());
                    break;
                }
                if (rd == 0) break;
                if (res.body.size() < kMaxDavResponseBytes) {
                    res.body.append(buf, std::min<std::size_t>(rd, kMaxDavResponseBytes - res.body.size()));
                }
            }
        }
        ::InternetCloseHandle(hReq);
        ::InternetCloseHandle(hConn);
        ::InternetCloseHandle(hInet);
        return res;
    }
}
