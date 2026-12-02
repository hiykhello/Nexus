module;
#include <cerrno>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/ipv6_address.hpp>
#include <boost/corosio/tcp_socket.hpp>

module relay:tcp_listener_helpers;
import std;
import corosio;
import platform.socket_options;
import :types;

namespace relay::tcp_listener_detail {
    namespace io = ::corosio;

    using NativeSocketHandle = decltype(std::declval<io::tcp_socket const&>().native_handle());

    inline constexpr NativeSocketHandle kInvalidNativeSocket =
        std::is_unsigned_v<NativeSocketHandle> ? ~NativeSocketHandle(0) : static_cast<NativeSocketHandle>(-1);

    [[nodiscard]] inline constexpr auto is_valid_native_socket(NativeSocketHandle h) noexcept -> bool {
        if constexpr (std::is_unsigned_v<NativeSocketHandle>) return h != kInvalidNativeSocket;
        else return h >= 0;
    }

    inline auto close_native_socket(NativeSocketHandle h) noexcept -> void {
        if (!is_valid_native_socket(h)) return;
#if defined(_WIN32)
        (void)::closesocket(static_cast<SOCKET>(h));
#else
        platform::close_unadopted_socket(h);
#endif
    }

    // Explicitly detach a Windows socket's underlying FILE_OBJECT from its IOCP
    // (FileReplaceCompletionInformation = 61) so callers can verify success before
    // releasing ownership, since Corosio's socket release() is best-effort.
    [[nodiscard]] inline auto dissociate_native_socket(NativeSocketHandle h) noexcept -> bool {
        if (!is_valid_native_socket(h)) return false;
#if defined(_WIN32)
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
#else
        return true;
#endif
    }

    [[nodiscard]] inline auto duplicate_native_socket(NativeSocketHandle src) noexcept
        -> std::expected<NativeSocketHandle, std::error_code> {
        if (!is_valid_native_socket(src))
            return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
#if defined(_WIN32)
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
#else
        int dup = ::fcntl(src, F_DUPFD_CLOEXEC, 0);
        if (dup < 0) return std::unexpected(std::error_code(errno, std::generic_category()));
        return dup;
#endif
    }

    [[nodiscard]] inline auto listen_native_socket(NativeSocketHandle fd) noexcept -> std::error_code {
        if (!is_valid_native_socket(fd)) return std::make_error_code(std::errc::bad_file_descriptor);
#if defined(_WIN32)
        if (::listen(static_cast<SOCKET>(fd), SOMAXCONN) == SOCKET_ERROR)
            return {static_cast<int>(::WSAGetLastError()), std::system_category()};
#else
        if (::listen(fd, SOMAXCONN) < 0) return {errno, std::generic_category()};
#endif
        return {};
    }

    inline auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void {
#if defined(_WIN32)
        if (!is_valid_native_socket(h)) return;
        BOOL one = TRUE;
        (void)::setsockopt(static_cast<SOCKET>(h), IPPROTO_TCP, TCP_NODELAY,
            reinterpret_cast<char const*>(&one), static_cast<int>(sizeof(one)));
#elif !defined(__linux__)
        if (is_valid_native_socket(h)) platform::tune_tcp_low_latency(h);
#else
        (void)h;
#endif
    }

    // Move-only RAII guard for a released native TCP socket in cross-worker handoff.
    class AdoptedNativeSocket {
        NativeSocketHandle handle_ = kInvalidNativeSocket;
    public:
        AdoptedNativeSocket() noexcept = default;
        explicit AdoptedNativeSocket(NativeSocketHandle h) noexcept : handle_(h) {}
        AdoptedNativeSocket(AdoptedNativeSocket const&) = delete;
        auto operator=(AdoptedNativeSocket const&) -> AdoptedNativeSocket& = delete;
        AdoptedNativeSocket(AdoptedNativeSocket&& other) noexcept
            : handle_(std::exchange(other.handle_, kInvalidNativeSocket)) {}
        auto operator=(AdoptedNativeSocket&& other) noexcept -> AdoptedNativeSocket& {
            if (this != &other) { reset(); handle_ = std::exchange(other.handle_, kInvalidNativeSocket); }
            return *this;
        }
        ~AdoptedNativeSocket() { reset(); }
        [[nodiscard]] auto valid() const noexcept -> bool { return is_valid_native_socket(handle_); }
        [[nodiscard]] auto handle_ref() noexcept -> NativeSocketHandle& { return handle_; }
        [[nodiscard]] auto release() noexcept -> NativeSocketHandle {
            return std::exchange(handle_, kInvalidNativeSocket);
        }
        auto reset() noexcept -> void {
            close_native_socket(std::exchange(handle_, kInvalidNativeSocket));
        }
    };

    // Linux accept can report errors from a pending connection or
    // temporary descriptor and kernel buffer exhaustion.
    inline auto transient_accept_error(std::error_code error) noexcept -> bool {
        return error == std::errc::connection_aborted || error == std::errc::interrupted ||
            error == std::errc::network_down || error == std::errc::protocol_error ||
            error == std::errc::no_protocol_option || error == std::errc::host_unreachable ||
            error == std::errc::operation_not_supported || error == std::errc::network_unreachable ||
            error == std::errc::too_many_files_open || error == std::errc::too_many_files_open_in_system ||
            error == std::errc::no_buffer_space || error == std::errc::not_enough_memory
#ifdef EHOSTDOWN
            || error.default_error_condition() == std::error_condition(EHOSTDOWN, std::generic_category())
#endif
#ifdef ENONET
            || error.default_error_condition() == std::error_condition(ENONET, std::generic_category())
#endif
            ;
    }

    inline auto listener_endpoint(std::uint16_t port, bool ipv6,
        std::optional<std::array<std::uint8_t, 16>> const& address) -> io::endpoint {
        if (!address)
            return ipv6 ? io::endpoint(io::ipv6_address::loopback(), port)
                        : io::endpoint(io::ipv4_address::loopback(), port);
        if (ipv6) return {io::ipv6_address(*address), port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(address->begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), port};
    }
}
