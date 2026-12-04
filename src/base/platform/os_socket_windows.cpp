module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <cstring>
#include <winsock2.h>
#include <ws2tcpip.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module platform.os_socket;
import std;
import platform.ip_address;

namespace platform {
    namespace {
        [[nodiscard]] auto encode_peer(SocketPeer const& peer, sockaddr_storage& out) noexcept -> int {
            std::memset(&out, 0, sizeof(out));
            if (peer.family == 6) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                a.sin6_port = host_to_net16(peer.port);
                a.sin6_scope_id = peer.scope_id;
                std::memcpy(&a.sin6_addr, peer.address.data(), 16);
                std::memcpy(&out, &a, sizeof(a));
                return static_cast<int>(sizeof(a));
            }
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = host_to_net16(peer.port);
            std::memcpy(&a.sin_addr, peer.address.data(), 4);
            std::memcpy(&out, &a, sizeof(a));
            return static_cast<int>(sizeof(a));
        }

        [[nodiscard]] auto is_retry_io() noexcept -> bool {
            int const e = ::WSAGetLastError();
            return e == WSAEWOULDBLOCK || e == WSAEINTR;
        }
    }

    auto ensure_sockets_initialized() noexcept -> void {
        static bool const ok = []() noexcept {
            WSADATA data{};
            return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
        }();
        (void)ok;
    }

    auto enable_tcp_nodelay(std::uintptr_t handle) noexcept -> void {
        if (handle == kInvalidSocketHandle) return;
        BOOL one = TRUE;
        (void)::setsockopt(static_cast<SOCKET>(handle), IPPROTO_TCP, TCP_NODELAY,
            reinterpret_cast<char const*>(&one), sizeof(one));
    }

    auto query_peer_endpoint(std::uintptr_t handle) noexcept -> std::optional<SocketPeer> {
        if (handle == kInvalidSocketHandle) return std::nullopt;
        sockaddr_storage ss{};
        int len = static_cast<int>(sizeof(ss));
        if (::getpeername(static_cast<SOCKET>(handle), reinterpret_cast<sockaddr*>(&ss), &len) != 0 || len <= 0)
            return std::nullopt;
        return decode_sockaddr_peer_scoped(&ss, std::min<std::size_t>(static_cast<std::size_t>(len), sizeof(ss)));
    }

    auto query_local_endpoint(std::uintptr_t handle) noexcept -> std::optional<SocketPeer> {
        if (handle == kInvalidSocketHandle) return std::nullopt;
        sockaddr_storage ss{};
        int len = static_cast<int>(sizeof(ss));
        if (::getsockname(static_cast<SOCKET>(handle), reinterpret_cast<sockaddr*>(&ss), &len) != 0 || len <= 0)
            return std::nullopt;
        return decode_sockaddr_peer_scoped(&ss, std::min<std::size_t>(static_cast<std::size_t>(len), sizeof(ss)));
    }

    auto resolve_socket_endpoints(std::string_view host, std::uint16_t port, bool datagram)
        -> std::vector<SocketPeer> {
        ensure_sockets_initialized();
        addrinfo hints{};
        hints.ai_socktype = datagram ? SOCK_DGRAM : SOCK_STREAM;
        addrinfo* raw = nullptr;
        std::string host_s(host), port_s = std::to_string(port);
        if (::getaddrinfo(host_s.c_str(), port_s.c_str(), &hints, &raw) != 0 || !raw) return {};
        struct FreeAi { addrinfo* p; ~FreeAi() { if (p) ::freeaddrinfo(p); } } guard{raw};
        std::vector<SocketPeer> out;
        for (auto* ai = raw; ai != nullptr; ai = ai->ai_next) {
            if (auto decoded = decode_sockaddr_peer_scoped(ai->ai_addr, static_cast<std::size_t>(ai->ai_addrlen)))
                out.push_back(*decoded);
        }
        return out;
    }

    auto open_udp_probe_socket(std::uint8_t family, bool nonblocking) noexcept -> OwnedSocket {
        if (family != 4 && family != 6) return {};
        ensure_sockets_initialized();
        SOCKET const s = ::socket(family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        if (s == INVALID_SOCKET) return {};
        if (nonblocking) {
            u_long nb = 1;
            ::ioctlsocket(s, FIONBIO, &nb);
        }
        return OwnedSocket{static_cast<std::uintptr_t>(s)};
    }

    auto connect_udp_socket_peer(std::uintptr_t handle, SocketPeer const& dst) noexcept -> bool {
        if (handle == kInvalidSocketHandle || (dst.family != 4 && dst.family != 6)) return false;
        sockaddr_storage ss{};
        int const slen = encode_peer(dst, ss);
        return ::connect(static_cast<SOCKET>(handle), reinterpret_cast<sockaddr const*>(&ss), slen) == 0;
    }

    auto wait_socket_status(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> SocketWaitStatus {
        if (handle == kInvalidSocketHandle) return SocketWaitStatus::error;
        auto const s = static_cast<SOCKET>(handle);
        auto const end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
            if (rem < 0) rem = 0;
            fd_set fds, efds;
            FD_ZERO(&fds); FD_SET(s, &fds);
            FD_ZERO(&efds); FD_SET(s, &efds);
            timeval tv{static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000)};
            int const rc = ::select(0, for_write ? nullptr : &fds, for_write ? &fds : nullptr, &efds, &tv);
            if (rc == SOCKET_ERROR) {
                if (::WSAGetLastError() == WSAEINTR) continue;
                return SocketWaitStatus::error;
            }
            if (rc == 0) return SocketWaitStatus::timeout;
            if (FD_ISSET(s, &efds)) return SocketWaitStatus::error;
            if (FD_ISSET(s, &fds)) return SocketWaitStatus::ready;
            return SocketWaitStatus::timeout;
        }
    }

    auto wait_socket_ready(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> bool {
        return wait_socket_status(handle, for_write, timeout_ms) == SocketWaitStatus::ready;
    }

    auto tcp_connect_timed(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms,
        SocketPeer* connected_peer, double* connect_ms) -> std::expected<OwnedSocket, std::string> {
        ensure_sockets_initialized();
        auto const endpoints = resolve_socket_endpoints(host, port, false);
        if (endpoints.empty()) return std::unexpected("DNS resolution failed");
        for (auto const& ep : endpoints) {
            SOCKET const s = ::socket(ep.family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
            if (s == INVALID_SOCKET) continue;
            OwnedSocket sock{static_cast<std::uintptr_t>(s)};
            u_long nb = 1;
            ::ioctlsocket(s, FIONBIO, &nb);
            sockaddr_storage ss{};
            int const slen = encode_peer(ep, ss);
            auto const t0 = std::chrono::steady_clock::now();
            int const rc = ::connect(s, reinterpret_cast<sockaddr const*>(&ss), slen);
            if (rc == SOCKET_ERROR && ::WSAGetLastError() != WSAEWOULDBLOCK) continue;
            if (rc != 0) {
                if (!wait_socket_ready(sock.get(), true, timeout_ms)) continue;
                int so_err = 0;
                int elen = sizeof(so_err);
                if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &elen) != 0 || so_err != 0)
                    continue;
            }
            if (connect_ms) *connect_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (connected_peer) *connected_peer = ep;
            return sock;
        }
        return std::unexpected("TCP connect failed or timed out");
    }

    auto tcp_write_all_timed(std::uintptr_t handle, std::span<std::uint8_t const> data,
        std::uint32_t timeout_ms) noexcept -> bool {
        if (handle == kInvalidSocketHandle) return false;
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (std::size_t off = 0; off < data.size();) {
            auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0 || !wait_socket_ready(handle, true, static_cast<std::uint32_t>(rem))) return false;
            int const n = ::send(static_cast<SOCKET>(handle),
                reinterpret_cast<char const*>(data.data() + off), static_cast<int>(data.size() - off), 0);
            if (n < 0 && is_retry_io()) continue;
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto tcp_read_exact_timed(std::uintptr_t handle, std::span<std::uint8_t> data,
        std::uint32_t timeout_ms) noexcept -> bool {
        if (handle == kInvalidSocketHandle) return false;
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (std::size_t off = 0; off < data.size();) {
            auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0 || !wait_socket_ready(handle, false, static_cast<std::uint32_t>(rem))) return false;
            int const n = ::recv(static_cast<SOCKET>(handle),
                reinterpret_cast<char*>(data.data() + off), static_cast<int>(data.size() - off), 0);
            if (n < 0 && is_retry_io()) continue;
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto socket_sendto_peer(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::uint8_t const> payload) noexcept -> bool {
        if (handle == kInvalidSocketHandle || (dst.family != 4 && dst.family != 6)) return false;
        sockaddr_storage ss{};
        int const slen = encode_peer(dst, ss);
        static constexpr char kEmpty = 0;
        return ::sendto(static_cast<SOCKET>(handle),
            payload.empty() ? &kEmpty : reinterpret_cast<char const*>(payload.data()),
            static_cast<int>(payload.size()), 0, reinterpret_cast<sockaddr const*>(&ss), slen) >= 0;
    }

    auto socket_recvfrom_bytes(std::uintptr_t handle, std::span<std::uint8_t> buf) noexcept -> std::ptrdiff_t {
        return socket_recvfrom_peer(handle, buf, nullptr);
    }

    auto socket_recvfrom_peer_status(std::uintptr_t handle, std::span<std::uint8_t> buf, SocketPeer* src) noexcept -> RecvFromResult {
        if (handle == kInvalidSocketHandle || buf.empty()) return {RecvFromResult::Status::error, 0};
        for (;;) {
            sockaddr_storage from{};
            int width = static_cast<int>(sizeof(from));
            int const n = ::recvfrom(static_cast<SOCKET>(handle), reinterpret_cast<char*>(buf.data()),
                static_cast<int>(buf.size()), 0, src ? reinterpret_cast<sockaddr*>(&from) : nullptr, src ? &width : nullptr);
            if (n < 0) {
                int const err = ::WSAGetLastError();
                if (err == WSAEINTR) continue;
                if (err == WSAEWOULDBLOCK) return {RecvFromResult::Status::would_block, 0};
                if (err == WSAEMSGSIZE) return {RecvFromResult::Status::oversized, 0};
                return {RecvFromResult::Status::error, 0};
            }
            if (src) {
                if (width > 0) {
                    if (auto decoded = decode_sockaddr_peer_scoped(&from, std::min<std::size_t>(static_cast<std::size_t>(width), sizeof(from))))
                        *src = *decoded;
                    else *src = {};
                } else *src = {};
            }
            return {RecvFromResult::Status::ok, static_cast<std::size_t>(n)};
        }
    }

    auto socket_recvfrom_peer(std::uintptr_t handle, std::span<std::uint8_t> buf, SocketPeer* src) noexcept -> std::ptrdiff_t {
        auto const r = socket_recvfrom_peer_status(handle, buf, src);
        return r.status == RecvFromResult::Status::ok ? static_cast<std::ptrdiff_t>(r.bytes) : -1;
    }
}
