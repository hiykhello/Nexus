module;
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>

module net.tcp_fast_open;
import std;
import corosio;
import platform.socket_options;

namespace net::tfo_detail {
    auto send_fast_open(std::uintptr_t handle, corosio::endpoint const& endpoint,
                        std::span<std::uint8_t const> payload) noexcept -> FastOpenSendOutcome {
#ifdef MSG_FASTOPEN
        if (handle == platform::kInvalidSocketHandle ||
            handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
            return {std::make_error_code(std::errc::bad_file_descriptor), 0, false};
        int const fd = static_cast<int>(handle);
        sockaddr_storage address{};
        socklen_t length = 0;
        if (endpoint.is_v4()) {
            auto* value = reinterpret_cast<sockaddr_in*>(&address);
            value->sin_family = AF_INET;
            value->sin_port = htons(endpoint.port());
            auto bytes = endpoint.address().to_v4().to_bytes();
            std::memcpy(&value->sin_addr, bytes.data(), bytes.size());
            length = sizeof(*value);
        } else {
            auto* value = reinterpret_cast<sockaddr_in6*>(&address);
            value->sin6_family = AF_INET6;
            value->sin6_port = htons(endpoint.port());
            auto ip = endpoint.address().to_v6();
            auto bytes = ip.to_bytes();
            std::memcpy(&value->sin6_addr, bytes.data(), bytes.size());
            value->sin6_scope_id = ip.scope_id();
            length = sizeof(*value);
        }
        auto count = ::sendto(fd, payload.data(), payload.size(), MSG_FASTOPEN | MSG_DONTWAIT | MSG_NOSIGNAL,
                              reinterpret_cast<sockaddr const*>(&address), length);
        if (count >= 0) return {{}, static_cast<std::size_t>(count), false};
        if (errno == EINPROGRESS) return {{}, 0, false};
        int const error = errno;
        return {{error, std::generic_category()}, 0, error == EPIPE || error == EOPNOTSUPP};
#else
        (void)handle; (void)endpoint; (void)payload;
        return {std::make_error_code(std::errc::operation_not_supported), 0, true};
#endif
    }

    auto finish_fast_open(std::uintptr_t handle) noexcept -> std::error_code {
#ifdef MSG_FASTOPEN
        if (handle == platform::kInvalidSocketHandle ||
            handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
            return std::make_error_code(std::errc::bad_file_descriptor);
        int const fd = static_cast<int>(handle);
        int socket_error = 0;
        socklen_t error_length = sizeof(socket_error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_length) < 0)
            return {errno, std::generic_category()};
        if (error_length != sizeof(socket_error))
            return std::make_error_code(std::errc::protocol_error);
        return {socket_error, std::generic_category()};
#else
        (void)handle;
        return std::make_error_code(std::errc::operation_not_supported);
#endif
    }
}
