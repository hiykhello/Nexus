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
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module relay;
import std;
import corosio;
import platform.ip_address;
import platform.socket_options;
import :tcp_listener_helpers;
import :platform;

namespace relay {
    namespace {
        auto accepted_endpoint(io::tcp_socket const& socket, bool peer_name) noexcept -> io::endpoint {
            auto const raw = static_cast<SOCKET>(socket.native_handle());
            if (raw == INVALID_SOCKET) return {};
            sockaddr_storage storage{};
            int size = static_cast<int>(sizeof(storage));
            int const rc = peer_name
                ? ::getpeername(raw, reinterpret_cast<sockaddr*>(&storage), &size)
                : ::getsockname(raw, reinterpret_cast<sockaddr*>(&storage), &size);
            if (rc != 0) return {};
            if (storage.ss_family == AF_INET && size >= static_cast<int>(sizeof(sockaddr_in))) {
                sockaddr_in peer{};
                std::memcpy(&peer, &storage, sizeof(peer));
                io::ipv4_address::bytes_type bytes;
                std::memcpy(bytes.data(), &peer.sin_addr, bytes.size());
                return {io::ipv4_address(bytes), platform::net_to_host16(peer.sin_port)};
            }
            if (storage.ss_family == AF_INET6 && size >= static_cast<int>(sizeof(sockaddr_in6))) {
                sockaddr_in6 peer{};
                std::memcpy(&peer, &storage, sizeof(peer));
                io::ipv6_address::bytes_type bytes;
                std::memcpy(bytes.data(), &peer.sin6_addr, bytes.size());
                if (std::ranges::all_of(std::span(bytes).first<10>(), [](auto byte) { return byte == 0; }) &&
                    bytes[10] == 255 && bytes[11] == 255) {
                    io::ipv4_address::bytes_type ipv4;
                    std::ranges::copy(std::span(bytes).last<4>(), ipv4.begin());
                    return {io::ipv4_address(ipv4), platform::net_to_host16(peer.sin6_port)};
                }
                return {io::ipv6_address(bytes, static_cast<std::uint32_t>(peer.sin6_scope_id)),
                        platform::net_to_host16(peer.sin6_port)};
            }
            return {};
        }
    }

    auto accepted_local(io::tcp_socket const& socket) noexcept -> io::endpoint {
        return accepted_endpoint(socket, false);
    }

    auto accepted_peer(io::tcp_socket const& socket) noexcept -> io::endpoint {
        return accepted_endpoint(socket, true);
    }

    namespace tcp_listener_detail {
        // Explicitly detach a Windows socket's underlying FILE_OBJECT from its IOCP
        // (FileReplaceCompletionInformation = 61) so callers can verify success before
        // releasing ownership, since Corosio's socket release() is best-effort.
        auto dissociate_native_socket(NativeSocketHandle h) noexcept -> bool {
            if (!is_valid_native_socket(h)) return false;
            using NtSetInformationFileFn = LONG(NTAPI*)(HANDLE, ULONG_PTR*, void*, ULONG, ULONG);
            static NtSetInformationFileFn const fn = []() noexcept -> NtSetInformationFileFn {
                if (HMODULE mod = ::GetModuleHandleW(L"ntdll.dll")) {
                    return reinterpret_cast<NtSetInformationFileFn>(
                        reinterpret_cast<void (*)()>(::GetProcAddress(mod, "NtSetInformationFile")));
                }
                return nullptr;
            }();
            if (!fn) return false;
            ULONG_PTR iosb[2] = {0, 0};
            void* info[2] = {nullptr, nullptr};
            constexpr ULONG kFileReplaceCompletionInformation = 61;
            return fn(reinterpret_cast<HANDLE>(static_cast<SOCKET>(h)), iosb, &info, sizeof(info),
                      kFileReplaceCompletionInformation) == 0;
        }

        auto duplicate_native_socket(NativeSocketHandle src) noexcept
            -> std::expected<NativeSocketHandle, std::error_code> {
            if (!is_valid_native_socket(src))
                return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            WSAPROTOCOL_INFOW info{};
            if (::WSADuplicateSocketW(static_cast<SOCKET>(src), ::GetCurrentProcessId(), &info) != 0)
                return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
            DWORD flags = WSA_FLAG_OVERLAPPED;
#ifdef WSA_FLAG_NO_HANDLE_INHERIT
            flags |= WSA_FLAG_NO_HANDLE_INHERIT;
#endif
            SOCKET dup = ::WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, flags);
            if (dup == INVALID_SOCKET)
                return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
            return static_cast<NativeSocketHandle>(dup);
        }

        auto listen_native_socket(NativeSocketHandle fd) noexcept -> std::error_code {
            if (!is_valid_native_socket(fd)) return std::make_error_code(std::errc::bad_file_descriptor);
            if (::listen(static_cast<SOCKET>(fd), SOMAXCONN) == SOCKET_ERROR)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
            return {};
        }

        auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void {
            if (is_valid_native_socket(h)) platform::tune_tcp_low_latency(platform::to_socket_handle(h));
        }
    }

    namespace udp_batch_platform {
        auto drain_udp_recv_batch(std::uintptr_t, int, KeepGoingFn, OnPacketFn, void*) -> void {}

        auto try_send_udp_batch_multi(std::uintptr_t, std::span<UdpBatchOutItem const>) noexcept
            -> std::expected<std::size_t, std::error_code> {
            return std::size_t{0};
        }

        auto try_send_udp_batch_single(std::uintptr_t, io::endpoint const&, std::span<UdpBatchSlice const>) noexcept
            -> std::expected<std::size_t, std::error_code> {
            return std::size_t{0};
        }
    }
}
