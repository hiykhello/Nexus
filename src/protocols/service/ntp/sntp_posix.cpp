module;
#include <cstring>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

module ntp;
import std;
import corosio;
import platform.socket_options;
import utility;

namespace ntp::platform_detail {
    auto resolve_interface_index(char const* name) noexcept -> std::uint32_t {
        return name ? static_cast<std::uint32_t>(::if_nametoindex(name)) : 0u;
    }

    auto os_resolve_host(std::string const& host, std::uint16_t port) -> std::vector<corosio::endpoint> {
        std::vector<corosio::endpoint> out;
        std::string port_str = std::to_string(port);
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) return out;
        utility::scope_exit free_res([res]() noexcept { ::freeaddrinfo(res); });
        for (addrinfo* rp = res; rp && out.size() < 8; rp = rp->ai_next) {
            corosio::endpoint ep{};
            if (rp->ai_family == AF_INET && rp->ai_addrlen >= static_cast<decltype(rp->ai_addrlen)>(sizeof(sockaddr_in))) {
                sockaddr_in sa{};
                std::memcpy(&sa, rp->ai_addr, sizeof(sa));
                corosio::ipv4_address::bytes_type b{};
                std::memcpy(b.data(), &sa.sin_addr, 4);
                ep = {corosio::ipv4_address(b), port};
            } else if (rp->ai_family == AF_INET6 && rp->ai_addrlen >= static_cast<decltype(rp->ai_addrlen)>(sizeof(sockaddr_in6))) {
                sockaddr_in6 sa{};
                std::memcpy(&sa, rp->ai_addr, sizeof(sa));
                corosio::ipv6_address::bytes_type b{};
                std::memcpy(b.data(), &sa.sin6_addr, 16);
                ep = {corosio::ipv6_address(b, static_cast<std::uint32_t>(sa.sin6_scope_id)), port};
            } else {
                continue;
            }
            if (std::ranges::find(out, ep) == out.end()) out.push_back(ep);
        }
        return out;
    }

    auto protect_udp_socket(std::uintptr_t handle) noexcept -> std::error_code {
        if (handle == platform::kInvalidSocketHandle ||
            handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
            return {};
        return platform::invoke_protect_fd(static_cast<int>(handle));
    }
}
