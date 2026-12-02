#pragma once
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace quic_audit_fixtures {
    using Clock = std::chrono::steady_clock;

    inline void require(bool cond, std::string_view msg) {
        if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }

    inline constexpr int kSendFlags =
#ifdef MSG_NOSIGNAL
        MSG_NOSIGNAL;
#else
        0;
#endif

    inline auto open_nb_sock(int type) -> int {
        int fd = ::socket(AF_INET, type, 0);
        if (fd < 0) return -1;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (int fl = ::fcntl(fd, F_GETFL, 0); fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
#ifdef SO_NOSIGPIPE
        int one = 1; (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        return fd;
    }

    inline auto bind_loopback(int fd) -> std::uint16_t {
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0, "loopback bind");
        socklen_t l = sizeof(a); ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l);
        return ntohs(a.sin_port);
    }

    struct UdpEcho {
        int fd = -1; std::uint16_t port = 0; std::atomic_bool stop{false}; std::thread th;
        UdpEcho() {
            fd = open_nb_sock(SOCK_DGRAM); require(fd >= 0, "udp echo sock"); port = bind_loopback(fd);
            th = std::thread([this] {
                std::array<std::uint8_t, 4096> buf{};
                while (!stop.load(std::memory_order_acquire)) {
                    pollfd p{fd, POLLIN, 0}; if (::poll(&p, 1, 5) <= 0) continue;
                    sockaddr_in peer{}; socklen_t pl = sizeof(peer);
                    if (auto n = ::recvfrom(fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &pl); n >= 0)
                        (void)::sendto(fd, buf.data(), static_cast<std::size_t>(n), kSendFlags, reinterpret_cast<sockaddr const*>(&peer), pl);
                }
            });
        }
        ~UdpEcho() { stop.store(true, std::memory_order_release); if (th.joinable()) th.join(); if (fd >= 0) ::close(fd); }
    };

    struct TcpServer {
        int fd = -1; std::uint16_t port = 0; bool stall = false; std::atomic_bool stop{false}; std::thread th;
        explicit TcpServer(bool stall_mode) : stall(stall_mode) {
            fd = open_nb_sock(SOCK_STREAM); require(fd >= 0, "tcp sock");
            int one = 1; ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            port = bind_loopback(fd); require(::listen(fd, 64) == 0, "tcp listen");
            th = std::thread([this] {
                std::vector<int> held;
                while (!stop.load(std::memory_order_acquire)) {
                    pollfd p{fd, POLLIN, 0}; if (::poll(&p, 1, 5) <= 0) continue;
                    int c = ::accept(fd, nullptr, nullptr); if (c < 0) continue;
                    (void)::fcntl(c, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
                    int one_c = 1; (void)::setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one_c, sizeof(one_c));
#endif
                    if (stall) { held.push_back(c); continue; }
                    std::thread([c] {
                        std::array<char, 4096> buf{};
                        for (ssize_t n; (n = ::recv(c, buf.data(), buf.size(), 0)) > 0; )
                            for (std::size_t off = 0; off < static_cast<std::size_t>(n); ) {
                                auto w = ::send(c, buf.data() + off, static_cast<std::size_t>(n) - off, kSendFlags);
                                if (w <= 0) { off = static_cast<std::size_t>(n); break; } off += static_cast<std::size_t>(w);
                            }
                        ::close(c);
                    }).detach();
                }
                for (int c : held) ::close(c);
            });
        }
        ~TcpServer() { stop.store(true, std::memory_order_release); if (th.joinable()) th.join(); if (fd >= 0) ::close(fd); }
    };

#if defined(__linux__)
    struct NatRebindProxy {
        int front_fd = -1, up_fd = -1; std::uint16_t front_port = 0; sockaddr_in server_addr{};
        std::atomic_bool stop{false}, rebind_req{false};
        std::atomic<std::uint64_t> rebind_gen{0}; std::atomic<std::uint16_t> up_port{0}; std::thread th;
        explicit NatRebindProxy(std::uint16_t server_port) {
            front_fd = open_nb_sock(SOCK_DGRAM); up_fd = open_nb_sock(SOCK_DGRAM);
            require(front_fd >= 0 && up_fd >= 0, "nat socks");
            front_port = bind_loopback(front_fd); up_port.store(bind_loopback(up_fd), std::memory_order_release);
            server_addr.sin_family = AF_INET; server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); server_addr.sin_port = htons(server_port);
            th = std::thread([this] {
                std::array<std::uint8_t, 4096> buf{}; sockaddr_in client_addr{}; bool has_client = false;
                while (!stop.load(std::memory_order_acquire)) {
                    if (rebind_req.exchange(false, std::memory_order_acq_rel)) {
                        auto const prev_p = up_port.load(std::memory_order_relaxed);
                        int nfd = -1; std::uint16_t np = 0;
                        for (int tries = 0; tries < 8; ++tries) {
                            int cand = open_nb_sock(SOCK_DGRAM); if (cand < 0) break;
                            auto p = bind_loopback(cand);
                            if (p != prev_p) { nfd = cand; np = p; break; }
                            ::close(cand);
                        }
                        if (nfd >= 0) { ::close(up_fd); up_fd = nfd; up_port.store(np, std::memory_order_release); rebind_gen.fetch_add(1, std::memory_order_release); }
                    }
                    std::array<pollfd, 2> pfds{{{front_fd, POLLIN, 0}, {up_fd, POLLIN, 0}}};
                    if (::poll(pfds.data(), pfds.size(), 2) <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{}; socklen_t fl = sizeof(from);
                        if (auto n = ::recvfrom(front_fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &fl); n > 0) {
                            client_addr = from; has_client = true;
                            (void)::sendto(up_fd, buf.data(), static_cast<std::size_t>(n), kSendFlags, reinterpret_cast<sockaddr const*>(&server_addr), sizeof(server_addr));
                        }
                    }
                    if (pfds[1].revents & POLLIN)
                        if (auto n = ::recvfrom(up_fd, buf.data(), buf.size(), 0, nullptr, nullptr); n > 0 && has_client)
                            (void)::sendto(front_fd, buf.data(), static_cast<std::size_t>(n), kSendFlags, reinterpret_cast<sockaddr const*>(&client_addr), sizeof(client_addr));
                }
            });
        }
        auto trigger_rebind() -> void {
            auto const before = rebind_gen.load(std::memory_order_acquire);
            auto const prev_p = up_port.load(std::memory_order_acquire);
            rebind_req.store(true, std::memory_order_release);
            for (auto dl = Clock::now() + std::chrono::seconds(2); Clock::now() < dl && rebind_gen.load(std::memory_order_acquire) == before; )
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            require(rebind_gen.load(std::memory_order_acquire) > before && up_port.load(std::memory_order_acquire) != prev_p, "nat proxy upstream port changed");
        }
        ~NatRebindProxy() { stop.store(true, std::memory_order_release); if (th.joinable()) th.join(); if (front_fd >= 0) ::close(front_fd); if (up_fd >= 0) ::close(up_fd); }
    };
#endif
}
#endif
