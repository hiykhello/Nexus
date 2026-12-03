// Bounded cross-platform Core CLI subprocess runner for desktop/src/workspace_composer.cpp.
#pragma once

namespace desktop::compose_detail {
    inline constexpr std::size_t kMaxComposeStdoutBytes = 16u * 1024u * 1024u;
    inline constexpr auto kComposeTimeout = std::chrono::seconds(15);

    inline auto path_to_utf8_cmp(std::filesystem::path const& p) -> std::string {
        auto u8 = p.u8string();
        return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
    }

#ifdef _WIN32
    inline auto utf8_to_wide_cmp(std::string_view s) -> std::wstring {
        if (s.empty()) return {};
        int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return {};
        std::wstring out(static_cast<std::size_t>(n), L'\0');
        ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
        return out;
    }

    inline auto quote_win_cmp_arg(std::wstring_view arg) -> std::wstring {
        std::wstring out{L'"'};
        std::size_t bs = 0;
        for (wchar_t ch : arg) {
            if (ch == L'\\') { ++bs; }
            else if (ch == L'"') { out.append(bs * 2 + 1, L'\\'); out.push_back(L'"'); bs = 0; }
            else { if (bs > 0) { out.append(bs, L'\\'); bs = 0; } out.push_back(ch); }
        }
        if (bs > 0) out.append(bs * 2, L'\\');
        out.push_back(L'"');
        return out;
    }

    inline auto run_core_compose_proc(std::vector<std::string> const& args) -> std::tuple<bool, int, std::string> {
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE r_pipe = nullptr, w_pipe = nullptr;
        if (!::CreatePipe(&r_pipe, &w_pipe, &sa, 0)) return {false, -1, "CreatePipe failed"};
        (void)::SetHandleInformation(r_pipe, HANDLE_FLAG_INHERIT, 0);

        std::wstring cmdline;
        for (std::size_t i = 0; i < args.size(); ++i) {
            if (i > 0) cmdline.push_back(L' ');
            cmdline += quote_win_cmp_arg(utf8_to_wide_cmp(args[i]));
        }
        auto bin_w = utf8_to_wide_cmp(args[0]);
        HANDLE nul_h = ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        STARTUPINFOW si{}; si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = (nul_h != INVALID_HANDLE_VALUE) ? nul_h : INVALID_HANDLE_VALUE;
        si.hStdOutput = w_pipe;
        si.hStdError = (nul_h != INVALID_HANDLE_VALUE) ? nul_h : INVALID_HANDLE_VALUE;

        PROCESS_INFORMATION pi{};
        BOOL created = ::CreateProcessW(bin_w.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        ::CloseHandle(w_pipe);
        if (nul_h != INVALID_HANDLE_VALUE) ::CloseHandle(nul_h);
        if (!created) { ::CloseHandle(r_pipe); return {false, -1, std::format("CreateProcessW failed ({})", ::GetLastError())}; }
        ::CloseHandle(pi.hThread);

        auto const deadline = std::chrono::steady_clock::now() + kComposeTimeout;
        std::string out;
        char buf[4096];
        bool timed_out = false;
        auto drain_pipe = [&] {
            for (;;) {
                DWORD avail = 0;
                if (!::PeekNamedPipe(r_pipe, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) break;
                DWORD want = static_cast<DWORD>(std::min<std::size_t>(sizeof(buf), avail));
                DWORD n = 0;
                if (!::ReadFile(r_pipe, buf, want, &n, nullptr) || n == 0) break;
                if (out.size() < kMaxComposeStdoutBytes) {
                    out.append(buf, std::min<std::size_t>(n, kMaxComposeStdoutBytes - out.size()));
                }
            }
        };
        for (;;) {
            drain_pipe();
            DWORD wait_rc = ::WaitForSingleObject(pi.hProcess, 25);
            if (wait_rc == WAIT_OBJECT_0) { drain_pipe(); break; }
            if (std::chrono::steady_clock::now() >= deadline) {
                timed_out = true;
                ::TerminateProcess(pi.hProcess, 1);
                (void)::WaitForSingleObject(pi.hProcess, 2000);
                break;
            }
        }
        ::CloseHandle(r_pipe);
        DWORD code = 1;
        if (!timed_out) ::GetExitCodeProcess(pi.hProcess, &code);
        ::CloseHandle(pi.hProcess);
        if (timed_out) return {false, -1, "Core workspace command timed out"};
        return {true, static_cast<int>(code), std::move(out)};
    }
#else
    inline auto run_core_compose_proc(std::vector<std::string> const& args) -> std::tuple<bool, int, std::string> {
        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) return {false, -1, "pipe() failed"};
        (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (auto const& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        pid_t child = ::fork();
        if (child < 0) {
            if (devnull >= 0) ::close(devnull);
            ::close(pipefd[0]); ::close(pipefd[1]);
            return {false, -1, "fork() failed"};
        }
        if (child == 0) {
            ::close(pipefd[0]);
            if (devnull >= 0) {
                if (devnull == STDIN_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                else (void)::dup2(devnull, STDIN_FILENO);
                if (devnull == STDERR_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                else (void)::dup2(devnull, STDERR_FILENO);
            }
            if (pipefd[1] == STDOUT_FILENO) (void)::fcntl(pipefd[1], F_SETFD, 0);
            else (void)::dup2(pipefd[1], STDOUT_FILENO);
            ::execv(args[0].c_str(), argv.data());
            ::_exit(127);
        }
        if (devnull >= 0) ::close(devnull);
        ::close(pipefd[1]);

        int flags = ::fcntl(pipefd[0], F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

        auto const deadline = std::chrono::steady_clock::now() + kComposeTimeout;
        std::string out;
        char buf[4096];
        bool timed_out = false;
        bool eof = false;
        while (!eof) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) { timed_out = true; break; }
            int rem_ms = static_cast<int>(std::min<std::int64_t>(
                200, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
            struct pollfd pfd{pipefd[0], POLLIN, 0};
            int pr = ::poll(&pfd, 1, std::max(1, rem_ms));
            if (pr < 0 && errno == EINTR) continue;
            if (pr < 0) break;
            if (pr == 0) continue;
            for (;;) {
                auto n = ::read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    if (out.size() < kMaxComposeStdoutBytes) {
                        out.append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), kMaxComposeStdoutBytes - out.size()));
                    }
                    continue;
                }
                if (n == 0) { eof = true; break; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                eof = true;
                break;
            }
            if (!eof && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) eof = true;
        }
        ::close(pipefd[0]);

        int st = 0;
        bool reaped = false;
        if (!timed_out) {
            for (;;) {
                pid_t w = ::waitpid(child, &st, WNOHANG);
                if (w == child) { reaped = true; break; }
                if (w < 0 && errno != EINTR) { reaped = true; break; }
                if (std::chrono::steady_clock::now() >= deadline) { timed_out = true; break; }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        if (timed_out) {
            (void)::kill(child, SIGKILL);
            while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
            return {false, -1, "Core workspace command timed out"};
        }
        if (!reaped) {
            while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
        }
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        return {true, code, std::move(out)};
    }
#endif
}
