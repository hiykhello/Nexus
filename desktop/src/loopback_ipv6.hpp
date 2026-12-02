// Pure C++ RFC 4291 IPv6 loopback (::1) parser supporting compressed and expanded forms (e.g. 0::1, 0:0::0001).
#pragma once

namespace desktop::net_detail {
    inline auto is_ipv6_loopback_addr(std::string_view host) noexcept -> bool {
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }
        if (host.empty() || !host.contains(':')) return false;
        auto parse_side = [](std::string_view side, std::array<std::uint16_t, 8>& dst, std::size_t& count) noexcept -> bool {
            count = 0;
            if (side.empty()) return true;
            for (std::size_t pos = 0;;) {
                auto colon = side.find(':', pos);
                auto tok = (colon == std::string_view::npos) ? side.substr(pos) : side.substr(pos, colon - pos);
                if (count >= 8 || tok.empty() || tok.size() > 4) return false;
                std::uint16_t val = 0;
                for (char ch : tok) {
                    std::uint16_t d = 16;
                    if (ch >= '0' && ch <= '9') d = static_cast<std::uint16_t>(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') d = static_cast<std::uint16_t>(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') d = static_cast<std::uint16_t>(ch - 'A' + 10);
                    else return false;
                    val = static_cast<std::uint16_t>((val << 4) | d);
                }
                dst[count++] = val;
                if (colon == std::string_view::npos) return true;
                pos = colon + 1;
            }
        };
        std::array<std::uint16_t, 8> full{};
        auto dbl = host.find("::");
        if (dbl == std::string_view::npos) {
            std::size_t n = 0;
            if (!parse_side(host, full, n) || n != 8) return false;
        } else {
            if (host.find("::", dbl + 2) != std::string_view::npos) return false;
            std::array<std::uint16_t, 8> left{}, right{};
            std::size_t ln = 0, rn = 0;
            if (!parse_side(host.substr(0, dbl), left, ln)) return false;
            if (!parse_side(host.substr(dbl + 2), right, rn)) return false;
            if (ln + rn >= 8) return false;
            for (std::size_t i = 0; i < ln; ++i) full[i] = left[i];
            for (std::size_t i = 0; i < rn; ++i) full[8 - rn + i] = right[i];
        }
        for (std::size_t i = 0; i < 7; ++i) {
            if (full[i] != 0) return false;
        }
        return full[7] == 1;
    }
}
