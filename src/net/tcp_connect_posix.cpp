module;
#include <net/if.h>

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
