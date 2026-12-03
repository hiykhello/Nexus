module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#endif

module net.tcp_connect;
import std;

namespace net::detail {
    auto interface_name_to_index(std::string_view name) noexcept -> std::uint32_t {
        if (name.empty() || name.size() >= 64 || name.find('\0') != std::string_view::npos) return 0;
        std::array<char, 64> buf{};
        std::ranges::copy(name, buf.begin());
        return static_cast<std::uint32_t>(::if_nametoindex(buf.data()));
    }
}
