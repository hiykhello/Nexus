module;
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#if defined(__linux__)
#include <linux/netfilter_ipv4.h>
#endif

module platform.socket_fast_io;
import std;
import platform.ip_address;
import platform.socket_options;

namespace platform {
    namespace {
        [[nodiscard]] auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == kInvalidSocketHandle || handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }

        [[nodiscard]] auto encode_peer(SocketPeer const& peer, sockaddr_storage& out) noexcept -> socklen_t {
            if (peer.family == 6) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                a.sin6_port = host_to_net16(peer.port);
                a.sin6_scope_id = peer.scope_id;
                std::memcpy(&a.sin6_addr, peer.address.data(), 16);
                std::memcpy(&out, &a, sizeof(a));
                return static_cast<socklen_t>(sizeof(a));
            }
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = host_to_net16(peer.port);
            std::memcpy(&a.sin_addr, peer.address.data(), 4);
            std::memcpy(&out, &a, sizeof(a));
            return static_cast<socklen_t>(sizeof(a));
        }
    }

    auto try_recv_nonblock(std::uintptr_t handle, std::span<std::byte> buf) noexcept -> FastIoResult {
        int const fd = to_fd(handle);
        if (fd < 0 || buf.empty()) return {FastIoStatus::would_block, 0, {}};
        for (;;) {
            ssize_t const r = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
            if (r > 0) return {FastIoStatus::ok, static_cast<std::size_t>(r), {}};
            if (r == 0) return {FastIoStatus::eof, 0, {}};
            int const err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return {FastIoStatus::would_block, 0, {}};
            return {FastIoStatus::error, 0, {err, std::generic_category()}};
        }
    }

    auto try_send_nonblock(std::uintptr_t handle, std::span<std::byte const> buf) noexcept -> FastIoResult {
        int const fd = to_fd(handle);
        if (fd < 0) return {FastIoStatus::would_block, 0, {}};
        if (buf.empty()) return {FastIoStatus::ok, 0, {}};
#ifdef MSG_NOSIGNAL
        constexpr int kFlags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
        constexpr int kFlags = MSG_DONTWAIT;
#endif
        for (;;) {
            ssize_t const w = ::send(fd, buf.data(), buf.size(), kFlags);
            if (w > 0) return {FastIoStatus::ok, static_cast<std::size_t>(w), {}};
            if (w == 0) return {FastIoStatus::would_block, 0, {}};
            int const err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return {FastIoStatus::would_block, 0, {}};
            return {FastIoStatus::error, 0, {err, std::generic_category()}};
        }
    }

    auto has_nonblock_udp_sendto() noexcept -> bool { return true; }
    auto has_nonblock_udp_recvfrom() noexcept -> bool { return true; }

    auto try_sendto_nonblock(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::byte const> payload) noexcept -> FastIoResult {
        int const fd = to_fd(handle);
        if (fd < 0 || (dst.family != 4 && dst.family != 6))
            return {FastIoStatus::error, 0, std::make_error_code(std::errc::invalid_argument)};
        sockaddr_storage ss{};
        auto const slen = encode_peer(dst, ss);
        static constexpr std::byte kEmpty{0};
#ifdef MSG_NOSIGNAL
        constexpr int kFlags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
        constexpr int kFlags = MSG_DONTWAIT;
#endif
        for (;;) {
            ssize_t const sent = ::sendto(fd, payload.empty() ? &kEmpty : payload.data(), payload.size(),
                kFlags, reinterpret_cast<sockaddr const*>(&ss), slen);
            if (sent >= 0) return {FastIoStatus::ok, static_cast<std::size_t>(sent), {}};
            int const err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return {FastIoStatus::would_block, 0, {}};
            return {FastIoStatus::error, 0, {err, std::generic_category()}};
        }
    }

    auto decode_sockaddr_peer_scoped(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer> {
        constexpr std::size_t kFamilyOffset = offsetof(sockaddr, sa_family);
        if (!addr || len < kFamilyOffset + sizeof(sa_family_t)) return std::nullopt;
        sa_family_t family{};
        std::memcpy(&family, static_cast<char const*>(addr) + kFamilyOffset, sizeof(family));
        if (family == AF_INET && len >= sizeof(sockaddr_in)) {
            sockaddr_in a{};
            std::memcpy(&a, addr, sizeof(a));
            SocketPeer ep{4, {}, net_to_host16(a.sin_port)};
            std::memcpy(ep.address.data(), &a.sin_addr, 4);
            return ep;
        }
        if (family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
            sockaddr_in6 a{};
            std::memcpy(&a, addr, sizeof(a));
            SocketPeer ep{6, {}, net_to_host16(a.sin6_port), static_cast<std::uint32_t>(a.sin6_scope_id)};
            std::memcpy(ep.address.data(), &a.sin6_addr, 16);
            return ep;
        }
        return std::nullopt;
    }

    auto decode_sockaddr_peer(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer> {
        auto ep = decode_sockaddr_peer_scoped(addr, len);
        if (ep && ep->family == 6 && ep->scope_id != 0) return std::nullopt;
        return ep;
    }

    auto try_recvfrom_nonblock(std::uintptr_t handle, std::span<std::byte> buf) noexcept -> FastDatagramResult {
        int const fd = to_fd(handle);
        if (fd < 0) return {FastIoStatus::error, {}, 0, false, std::make_error_code(std::errc::bad_file_descriptor)};
        sockaddr_storage from{};
        socklen_t width = sizeof(from);
        ssize_t const count = ::recvfrom(fd, buf.data(), buf.size(), MSG_DONTWAIT | MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&from), &width);
        if (count < 0) {
            int const err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) return {FastIoStatus::would_block};
            return {FastIoStatus::error, {}, 0, false, {err, std::generic_category()}};
        }
        auto const size = static_cast<std::size_t>(count);
        if (size > buf.size()) return {FastIoStatus::ok, {}, size, true, {}};
        auto peer = decode_sockaddr_peer(&from, std::min<std::size_t>(static_cast<std::size_t>(width), sizeof(from)));
        if (!peer) return {FastIoStatus::ok, {}, size, false, {}};
        return {FastIoStatus::ok, *peer, size, false, {}};
    }

    auto query_original_dst(std::uintptr_t handle, bool ipv6, bool allow_scoped_dns) noexcept
        -> std::optional<OriginalDestination> {
#if defined(__linux__) && defined(SO_ORIGINAL_DST)
        int const fd = to_fd(handle);
        if (fd < 0) return std::nullopt;
        if (ipv6) {
            sockaddr_in6 original{};
            socklen_t size = sizeof(original);
            if (::getsockopt(fd, IPPROTO_IPV6, SO_ORIGINAL_DST, &original, &size) < 0 ||
                size != sizeof(original) || original.sin6_family != AF_INET6)
                return std::nullopt;
            auto const port = net_to_host16(original.sin6_port);
            if (original.sin6_scope_id && !(allow_scoped_dns && port == 53)) return std::nullopt;
            OriginalDestination dst{};
            dst.ipv6 = true;
            std::memcpy(dst.address.data(), original.sin6_addr.s6_addr, 16);
            dst.scope_id = original.sin6_scope_id;
            dst.port = port;
            return dst;
        }
        sockaddr_in original{};
        socklen_t size = sizeof(original);
        if (::getsockopt(fd, IPPROTO_IP, SO_ORIGINAL_DST, &original, &size) < 0 ||
            size != sizeof(original) || original.sin_family != AF_INET)
            return std::nullopt;
        OriginalDestination dst{};
        dst.ipv6 = false;
        std::memcpy(dst.address.data(), &original.sin_addr, 4);
        dst.port = net_to_host16(original.sin_port);
        return dst;
#else
        (void)handle; (void)ipv6; (void)allow_scoped_dns;
        return std::nullopt;
#endif
    }

    auto enable_abortive_reset(std::uintptr_t handle) noexcept -> std::error_code {
        int const fd = to_fd(handle);
        if (fd < 0) return std::make_error_code(std::errc::bad_file_descriptor);
        ::linger rst{1, 0};
        if (::setsockopt(fd, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst)) == 0) return {};
        return {errno, std::generic_category()};
    }

    auto disable_udp_fragmentation(std::uintptr_t handle) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0) return false;
#if defined(__linux__) && defined(IP_MTU_DISCOVER) && defined(IPV6_MTU_DISCOVER)
        int mode = IP_PMTUDISC_DO;
        if (::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) < 0) return false;
        mode = IPV6_PMTUDISC_DO;
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &mode, sizeof(mode)) == 0;
#elif defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
        int on = 1;
        if (::setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on)) < 0) return false;
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on)) == 0;
#else
        return true;
#endif
    }

    auto try_splice_nonblock(std::uintptr_t in_handle, std::uintptr_t out_handle,
        std::size_t max_bytes) noexcept -> FastIoResult {
#if defined(__linux__)
        int const in_fd = to_fd(in_handle);
        int const out_fd = to_fd(out_handle);
        if (in_fd < 0 || out_fd < 0)
            return {FastIoStatus::error, 0, std::make_error_code(std::errc::bad_file_descriptor)};
        constexpr unsigned int kFlags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
        for (;;) {
            ssize_t const n = ::splice(in_fd, nullptr, out_fd, nullptr, max_bytes, kFlags);
            if (n > 0) return {FastIoStatus::ok, static_cast<std::size_t>(n), {}};
            if (n == 0) return {FastIoStatus::eof, 0, {}};
            int const err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return {FastIoStatus::would_block, 0, {}};
            if (err == EINVAL || err == ENOSYS || err == EOPNOTSUPP || err == EPERM || err == EACCES)
                return {FastIoStatus::unsupported, 0, {err, std::generic_category()}};
            return {FastIoStatus::error, 0, {err, std::generic_category()}};
        }
#else
        (void)in_handle; (void)out_handle; (void)max_bytes;
        return {FastIoStatus::unsupported, 0, {}};
#endif
    }

    auto duplicate_socket_handle(std::uintptr_t handle) noexcept -> std::expected<std::uintptr_t, std::error_code> {
        auto dup = duplicate_socket_fd(handle);
        if (!dup) return std::unexpected(dup.error());
        return to_socket_handle(*dup);
    }

    auto duplicate_socket_fd(std::uintptr_t handle) noexcept -> std::expected<int, std::error_code> {
        int const fd = to_fd(handle);
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        int const dup_fd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) return std::unexpected(std::error_code(errno, std::generic_category()));
        return dup_fd;
    }

    auto open_bound_udp_socket_handle(SocketPeer const& local) noexcept
        -> std::expected<BoundUdpSocketHandle, std::error_code> {
        auto bound = open_bound_udp_socket(local);
        if (!bound) return std::unexpected(bound.error());
        return BoundUdpSocketHandle{to_socket_handle(bound->fd), bound->local};
    }

    auto open_bound_udp_socket(SocketPeer const& local) noexcept -> std::expected<BoundUdpSocket, std::error_code> {
        if (local.family != 4 && local.family != 6)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto opened = open_physical_socket(local.family == 6, true, false, {});
        if (!opened) return std::unexpected(opened.error());
        int const fd = *opened;
        if (local.family == 6) {
            int on = 1;
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) < 0) {
                std::error_code ec{errno, std::generic_category()};
                close_unadopted_socket(fd);
                return std::unexpected(ec);
            }
        }
        sockaddr_storage ss{};
        auto const slen = encode_peer(local, ss);
        if (::bind(fd, reinterpret_cast<sockaddr const*>(&ss), slen) < 0) {
            std::error_code ec{errno, std::generic_category()};
            close_unadopted_socket(fd);
            return std::unexpected(ec);
        }
        sockaddr_storage bound{};
        socklen_t blen = sizeof(bound);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) < 0) {
            std::error_code ec{errno, std::generic_category()};
            close_unadopted_socket(fd);
            return std::unexpected(ec);
        }
        auto peer = local.family == 6 && local.scope_id != 0
            ? decode_sockaddr_peer_scoped(&bound, std::min<std::size_t>(static_cast<std::size_t>(blen), sizeof(bound)))
            : decode_sockaddr_peer(&bound, std::min<std::size_t>(static_cast<std::size_t>(blen), sizeof(bound)));
        if (!peer) {
            close_unadopted_socket(fd);
            return std::unexpected(std::make_error_code(std::errc::address_family_not_supported));
        }
        return BoundUdpSocket{fd, *peer};
    }

    auto send_raw_datagram(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::byte const> payload) noexcept -> FastIoResult {
        int const fd = to_fd(handle);
        if (fd < 0 || (dst.family != 4 && dst.family != 6))
            return {FastIoStatus::error, 0, std::make_error_code(std::errc::invalid_argument)};
        sockaddr_storage ss{};
        auto const slen = encode_peer(dst, ss);
        static constexpr std::byte kEmpty{0};
        ssize_t const sent = ::sendto(fd, payload.empty() ? &kEmpty : payload.data(), payload.size(), 0,
            reinterpret_cast<sockaddr const*>(&ss), slen);
        if (sent >= 0) return {FastIoStatus::ok, static_cast<std::size_t>(sent), {}};
        int const err = errno;
        if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) return {FastIoStatus::would_block, 0, {}};
        return {FastIoStatus::error, 0, {err, std::generic_category()}};
    }
}
