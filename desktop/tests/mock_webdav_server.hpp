// Loopback HTTP/1.1 mock WebDAV server shared by desktop/tests/workspace_sync_test.cpp.
#pragma once

namespace {
#ifdef _WIN32
    using SockFd = SOCKET;
    constexpr SockFd kInvalidSock = INVALID_SOCKET;
    auto close_sock(SockFd s) -> void { if (s != INVALID_SOCKET) ::closesocket(s); }
#else
    using SockFd = int;
    constexpr SockFd kInvalidSock = -1;
    auto close_sock(SockFd s) -> void { if (s >= 0) ::close(s); }
#endif

    // Local loopback HTTP/1.1 mock WebDAV server supporting HEAD/GET/PUT/MKCOL, Basic Auth, ETag & If-Match/If-None-Match.
    class MockWebDavServer {
        SockFd listen_fd_ = kInvalidSock;
        std::uint16_t port_ = 0;
        std::atomic<bool> stop_{false};
        std::thread thread_;

        struct BlobEntry {
            std::string etag;
            std::string body;
        };
        std::mutex mu_;
        std::string expected_auth_ = "Basic ZGF2dXNlcjpkYXZwYXNz"; // davuser:davpass
        std::unordered_map<std::string, BlobEntry> blobs_;
        std::string last_put_path_;
        std::string last_mkcol_path_;
        bool mkcol_seen_ = false;
        int put_seq_ = 0;
        bool force_next_put_412_ = false;
        bool omit_etag_ = false;
        bool fail_next_get_500_ = false;

        auto handle_client(SockFd cfd) -> void {
            std::string raw;
            char buf[4096];
            std::size_t hdr_end = std::string::npos;
            std::size_t content_len = 0;
            for (;;) {
                auto n = ::recv(cfd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                raw.append(buf, static_cast<std::size_t>(n));
                if (hdr_end == std::string::npos) {
                    hdr_end = raw.find("\r\n\r\n");
                    if (hdr_end != std::string::npos) {
                        auto h = std::string_view(raw).substr(0, hdr_end);
                        std::size_t p = 0;
                        while (p < h.size()) {
                            auto nl = h.find("\r\n", p);
                            auto line = (nl == std::string_view::npos) ? h.substr(p) : h.substr(p, nl - p);
                            p = (nl == std::string_view::npos) ? h.size() : nl + 2;
                            if (line.size() > 15) {
                                std::string low(line.substr(0, 15));
                                for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
                                if (low == "content-length:") {
                                    auto v = line.substr(15);
                                    while (!v.empty() && v.front() == ' ') v.remove_prefix(1);
                                    (void)std::from_chars(v.data(), v.data() + v.size(), content_len);
                                }
                            }
                        }
                    }
                }
                if (hdr_end != std::string::npos && raw.size() >= hdr_end + 4 + content_len) break;
            }
            if (hdr_end == std::string::npos) { close_sock(cfd); return; }

            auto head_sv = std::string_view(raw).substr(0, hdr_end);
            auto req_body = raw.substr(hdr_end + 4, content_len);
            auto first_nl = head_sv.find("\r\n");
            auto req_line = first_nl == std::string_view::npos ? head_sv : head_sv.substr(0, first_nl);
            auto sp = req_line.find(' ');
            std::string method = sp == std::string_view::npos ? "" : std::string(req_line.substr(0, sp));
            auto sp2 = sp == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp + 1);
            std::string req_path = (sp != std::string_view::npos && sp2 != std::string_view::npos)
                ? std::string(req_line.substr(sp + 1, sp2 - sp - 1)) : std::string{"/dav/nexus-workspace-v2.enc"};

            std::string auth, if_match, if_none_match;
            std::size_t pos = first_nl == std::string_view::npos ? head_sv.size() : first_nl + 2;
            while (pos < head_sv.size()) {
                auto nl = head_sv.find("\r\n", pos);
                auto line = (nl == std::string_view::npos) ? head_sv.substr(pos) : head_sv.substr(pos, nl - pos);
                pos = (nl == std::string_view::npos) ? head_sv.size() : nl + 2;
                auto col = line.find(':');
                if (col == std::string_view::npos) continue;
                std::string k(line.substr(0, col));
                for (char& c : k) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
                auto v = line.substr(col + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                if (k == "authorization") auth = std::string(v);
                else if (k == "if-match") if_match = std::string(v);
                else if (k == "if-none-match") if_none_match = std::string(v);
            }

            std::string resp;
            {
                std::lock_guard lk(mu_);
                auto it = blobs_.find(req_path);
                if (auth != expected_auth_) {
                    resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else if (method == "MKCOL") {
                    mkcol_seen_ = true;
                    last_mkcol_path_ = req_path;
                    resp = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else if (method == "HEAD") {
                    if (it == blobs_.end()) resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    else if (omit_etag_) resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", it->second.body.size());
                    else resp = std::format("HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", it->second.etag, it->second.body.size());
                } else if (method == "GET") {
                    if (fail_next_get_500_) {
                        fail_next_get_500_ = false;
                        resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    } else if (it == blobs_.end()) resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    else if (omit_etag_) resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", it->second.body.size(), it->second.body);
                    else resp = std::format("HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", it->second.etag, it->second.body.size(), it->second.body);
                } else if (method == "PUT") {
                    bool precond_fail = force_next_put_412_;
                    force_next_put_412_ = false;
                    if (!precond_fail && if_none_match == "*" && it != blobs_.end()) precond_fail = true;
                    if (!precond_fail && !if_match.empty() && (it == blobs_.end() || if_match != it->second.etag)) precond_fail = true;
                    if (precond_fail) {
                        resp = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    } else {
                        auto new_etag = std::format("\"etag-{}\"", ++put_seq_);
                        blobs_[req_path] = {new_etag, req_body};
                        last_put_path_ = req_path;
                        resp = std::format("HTTP/1.1 201 Created\r\nETag: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", new_etag);
                    }
                } else {
                    resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            }
            (void)::send(cfd, resp.data(), static_cast<int>(resp.size()), 0);
            close_sock(cfd);
        }

    public:
        MockWebDavServer() {
#ifdef _WIN32
            WSADATA wd{};
            (void)::WSAStartup(MAKEWORD(2, 2), &wd);
#endif
            listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
            if (listen_fd_ == kInvalidSock) throw std::runtime_error("mock WebDAV socket creation");
            int one = 1;
            (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<char const*>(&one), sizeof(one));
#ifdef _WIN32
            DWORD tv = 100;
            (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char const*>(&tv), sizeof(tv));
#else
            struct timeval tv{0, 100000};
            (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) throw std::runtime_error("mock WebDAV bind");
            if (::listen(listen_fd_, 16) != 0) throw std::runtime_error("mock WebDAV listen");
            socklen_t alen = sizeof(addr);
            if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) throw std::runtime_error("mock WebDAV getsockname");
            port_ = ntohs(addr.sin_port);
            thread_ = std::thread([this] {
                while (!stop_.load(std::memory_order_acquire)) {
                    SockFd cfd = ::accept(listen_fd_, nullptr, nullptr);
                    if (cfd == kInvalidSock) continue;
                    handle_client(cfd);
                }
            });
        }

        ~MockWebDavServer() {
            stop_.store(true, std::memory_order_release);
            close_sock(listen_fd_);
            if (thread_.joinable()) thread_.join();
        }

        auto base_url() const -> std::string { return std::format("http://127.0.0.1:{}/dav/", port_); }
        auto saw_mkcol() -> bool { std::lock_guard lk(mu_); return mkcol_seen_; }
        auto last_mkcol_path() -> std::string { std::lock_guard lk(mu_); return last_mkcol_path_; }
        auto last_put_path() -> std::string { std::lock_guard lk(mu_); return last_put_path_; }
        auto current_body(std::string const& p = "/dav/nexus-workspace-v2.enc") -> std::string {
            std::lock_guard lk(mu_); auto it = blobs_.find(p); return it == blobs_.end() ? std::string{} : it->second.body;
        }
        auto set_remote_state(std::string etag, std::string body, std::string path = "/dav/nexus-workspace-v2.enc") -> void {
            std::lock_guard lk(mu_); blobs_[std::move(path)] = {std::move(etag), std::move(body)};
        }
        auto erase_remote(std::string const& path) -> void { std::lock_guard lk(mu_); blobs_.erase(path); }
        auto set_omit_etag(bool on) -> void { std::lock_guard lk(mu_); omit_etag_ = on; }
        auto trigger_next_put_412() -> void { std::lock_guard lk(mu_); force_next_put_412_ = true; }
        auto trigger_next_get_500() -> void { std::lock_guard lk(mu_); fail_next_get_500_ = true; }
    };
}
