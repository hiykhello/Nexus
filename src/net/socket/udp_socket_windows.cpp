module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module net.udp_socket;
import std;
import platform.ip_address;
import platform.socket_options;

namespace net {
    namespace {
        auto last_socket_error_code() noexcept -> int {
            return static_cast<int>(::WSAGetLastError());
        }

        auto error(int code = last_socket_error_code()) -> std::error_code {
            switch (code) {
            case WSAEWOULDBLOCK: return std::make_error_code(std::errc::resource_unavailable_try_again);
            case WSAEMSGSIZE: return std::make_error_code(std::errc::message_size);
            case WSAEINTR: return std::make_error_code(std::errc::interrupted);
            default: return {code, std::system_category()};
            }
        }

        auto is_retryable(int code) noexcept -> bool {
            return code == WSAEWOULDBLOCK || code == WSAEINTR;
        }

        auto is_v4_mapped(std::uint8_t const* s6) noexcept -> bool {
            return std::ranges::all_of(std::span(s6, 10), [](auto b) { return b == 0; }) &&
                s6[10] == 0xff && s6[11] == 0xff;
        }

        auto address(UdpEndpoint const& peer) -> sockaddr_in6 {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = platform::host_to_net16(peer.port);
            if (peer.family == 4) {
                addr.sin6_addr.s6_addr[10] = 255;
                addr.sin6_addr.s6_addr[11] = 255;
                std::copy_n(peer.address.begin(), 4, addr.sin6_addr.s6_addr + 12);
            } else {
                std::ranges::copy(peer.address, addr.sin6_addr.s6_addr);
            }
            return addr;
        }

        auto peer(sockaddr_in6 const& addr) -> UdpEndpoint {
            UdpEndpoint result{};
            result.port = platform::net_to_host16(addr.sin6_port);
            if (is_v4_mapped(addr.sin6_addr.s6_addr)) {
                result.family = 4;
                std::copy_n(addr.sin6_addr.s6_addr + 12, 4, result.address.begin());
            } else {
                result.family = 6;
                std::copy_n(addr.sin6_addr.s6_addr, 16, result.address.begin());
            }
            return result;
        }
    }

    UdpSocket::~UdpSocket() { close(); }

    auto UdpSocket::close() noexcept -> void {
        closed_ = true;
        discard();
    }

    auto UdpSocket::discard() noexcept -> void {
        if (handle_ != platform::kInvalidSocketHandle) {
            platform::close_unadopted_socket(handle_);
            handle_ = platform::kInvalidSocketHandle;
        }
        bound_ = false;
        cached_local_.reset();
    }

    auto UdpSocket::open(bool ipv6_only, std::string const& network_namespace) -> std::expected<void, std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (handle_ != platform::kInvalidSocketHandle) return {};
        auto opened = platform::open_physical_socket_handle(true, true, false, network_namespace);
        if (!opened) return std::unexpected(opened.error());
        auto const sock = static_cast<SOCKET>(*opened);
        DWORD only = ipv6_only ? 1u : 0u;
        if (::setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char const*>(&only), sizeof(only)) != 0) {
            auto failure = error();
            platform::close_unadopted_socket(*opened);
            return std::unexpected(failure);
        }
        handle_ = *opened;
        return {};
    }

    auto UdpSocket::local_endpoint() const -> std::expected<UdpEndpoint, std::error_code> {
        if (closed_ || handle_ == platform::kInvalidSocketHandle)
            return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (cached_local_) return *cached_local_;
        sockaddr_in6 local{};
        int length = static_cast<int>(sizeof(local));
        if (::getsockname(static_cast<SOCKET>(handle_), reinterpret_cast<sockaddr*>(&local), &length) != 0) {
            int const err = last_socket_error_code();
            if (err == WSAEINVAL) return std::unexpected(std::make_error_code(std::errc::not_connected));
            return std::unexpected(error(err));
        }
        if (length != static_cast<int>(sizeof(local)) || local.sin6_family != AF_INET6 || local.sin6_scope_id)
            return std::unexpected(std::make_error_code(std::errc::address_family_not_supported));
        if (!local.sin6_port) return std::unexpected(std::make_error_code(std::errc::not_connected));
        auto ep = peer(local);
        cached_local_ = ep;
        return ep;
    }

    auto UdpSocket::bind(UdpEndpoint local) -> std::expected<void, std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if ((local.family != 4 && local.family != 6) ||
            (local.family == 4 && std::ranges::any_of(std::span(local.address).subspan(4), [](auto byte) { return byte != 0; })))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto opened = open();
        if (!opened) return opened;
        auto current = local_endpoint();
        if (current) return std::unexpected(std::make_error_code(std::errc::address_in_use));
        if (current.error() != std::errc::not_connected) return std::unexpected(current.error());
        auto selected = address(local);
        if (::bind(static_cast<SOCKET>(handle_), reinterpret_cast<sockaddr*>(&selected), static_cast<int>(sizeof(selected))) != 0)
            return std::unexpected(error());
        bound_ = true;
        if (local.port) cached_local_ = peer(selected);
        else cached_local_.reset();
        return {};
    }

    auto UdpSocket::send(UdpEndpoint target, std::span<std::uint8_t const> data) -> std::expected<void, std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if ((target.family != 4 && target.family != 6) || !target.port ||
            (target.family == 4 && std::ranges::any_of(std::span(target.address).subspan(4), [](auto b) { return b != 0; })))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
            return std::unexpected(std::make_error_code(std::errc::message_size));
        auto opened = open();
        if (!opened) return std::unexpected(opened.error());
        // Winsock2 requires a dual-stack AF_INET6 UDP socket to be explicitly bound
        // (e.g., to [::]:0) before sendto() with an IPv4-mapped IPv6 destination.
        if (!bound_) {
            sockaddr_in6 any{};
            any.sin6_family = AF_INET6;
            if (::bind(static_cast<SOCKET>(handle_), reinterpret_cast<sockaddr const*>(&any),
                static_cast<int>(sizeof(any))) != 0)
                return std::unexpected(error());
            bound_ = true;
        }
        auto destination = address(target);
        static constexpr char kEmpty = 0;
        int const n = ::sendto(static_cast<SOCKET>(handle_),
            data.empty() ? &kEmpty : reinterpret_cast<char const*>(data.data()),
            static_cast<int>(data.size()), 0,
            reinterpret_cast<sockaddr*>(&destination), static_cast<int>(sizeof(destination)));
        if (n == SOCKET_ERROR) return std::unexpected(error());
        if (static_cast<std::size_t>(n) != data.size()) return std::unexpected(std::make_error_code(std::errc::io_error));
        return {};
    }

    auto UdpSocket::receive_impl(std::span<std::uint8_t> buffer, int flags)
        -> std::expected<std::optional<UdpPacket>, std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (handle_ == platform::kInvalidSocketHandle || !bound_) return std::optional<UdpPacket>{};
        sockaddr_in6 from{};
        int length = static_cast<int>(sizeof(from));
        char dummy = 0;
        int const cap = static_cast<int>(std::min<std::size_t>(
            buffer.size(), static_cast<std::size_t>(std::numeric_limits<int>::max())));
        int const n = ::recvfrom(static_cast<SOCKET>(handle_),
            buffer.empty() ? &dummy : reinterpret_cast<char*>(buffer.data()),
            cap, flags, reinterpret_cast<sockaddr*>(&from), &length);
        if (n == SOCKET_ERROR) {
            int const err = last_socket_error_code();
            if (is_retryable(err)) return std::optional<UdpPacket>{};
            if (err == WSAEMSGSIZE) return std::optional{UdpPacket{UdpEndpoint{}, buffer.size() + 1, false}};
            return std::unexpected(error(err));
        }
        bool valid = length == static_cast<int>(sizeof(from)) && from.sin6_family == AF_INET6 &&
            !from.sin6_scope_id && static_cast<std::size_t>(n) <= buffer.size();
        return std::optional{UdpPacket{valid ? peer(from) : UdpEndpoint{}, static_cast<std::size_t>(n), valid}};
    }

    auto UdpSocket::peek(std::span<std::uint8_t> buffer) -> std::expected<std::optional<UdpPacket>, std::error_code> {
        return receive_impl(buffer, MSG_PEEK);
    }

    auto UdpSocket::receive(std::span<std::uint8_t> buffer) -> std::expected<std::optional<UdpPacket>, std::error_code> {
        return receive_impl(buffer, 0);
    }

    auto UdpSocket::consume() -> std::expected<std::optional<std::size_t>, std::error_code> {
        if (closed_ || handle_ == platform::kInvalidSocketHandle)
            return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (!bound_) return std::optional<std::size_t>{};
        std::array<char, 65536> discard;
        int const n = ::recvfrom(static_cast<SOCKET>(handle_), discard.data(),
            static_cast<int>(discard.size()), 0, nullptr, nullptr);
        if (n == SOCKET_ERROR) {
            int const err = last_socket_error_code();
            if (is_retryable(err)) return std::optional<std::size_t>{};
            if (err == WSAEMSGSIZE) return std::optional<std::size_t>{discard.size() + 1};
            return std::unexpected(error(err));
        }
        return std::optional{static_cast<std::size_t>(n)};
    }
}
