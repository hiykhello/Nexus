module platform.ip_address;
import std;

namespace platform {
    namespace {
        auto append_decimal(std::string& out, std::uint8_t value) -> void {
            if (value >= 100) out.push_back(static_cast<char>('0' + value / 100));
            if (value >= 10) out.push_back(static_cast<char>('0' + (value / 10) % 10));
            out.push_back(static_cast<char>('0' + value % 10));
        }

        auto append_hex16(std::string& out, std::uint16_t value) -> void {
            static constexpr char kHex[] = "0123456789abcdef";
            bool started = false;
            for (int shift = 12; shift >= 0; shift -= 4) {
                auto nibble = static_cast<unsigned>((value >> shift) & 0xfu);
                if (nibble || started || shift == 0) {
                    out.push_back(kHex[nibble]);
                    started = true;
                }
            }
        }
    }

    auto format_ipv4(std::span<std::uint8_t const, 4> bytes) -> std::string {
        std::string out;
        out.reserve(15);
        for (std::size_t i = 0; i < 4; ++i) {
            if (i > 0) out.push_back('.');
            append_decimal(out, bytes[i]);
        }
        return out;
    }

    auto format_ipv6(std::span<std::uint8_t const, 16> bytes) -> std::string {
        std::array<std::uint16_t, 8> words{};
        for (std::size_t i = 0; i < 8; ++i) {
            words[i] = static_cast<std::uint16_t>((static_cast<unsigned>(bytes[i * 2]) << 8) | bytes[i * 2 + 1]);
        }

        // Longest run of >= 2 consecutive zeros (leftmost wins ties, RFC 5952 §4.2.3).
        int best_base = -1, best_len = 0;
        int cur_base = -1, cur_len = 0;
        for (int i = 0; i < 8; ++i) {
            if (words[static_cast<std::size_t>(i)] == 0) {
                if (cur_base < 0) { cur_base = i; cur_len = 1; }
                else ++cur_len;
            } else {
                if (cur_base >= 0) {
                    if (cur_len > best_len) { best_base = cur_base; best_len = cur_len; }
                    cur_base = -1; cur_len = 0;
                }
            }
        }
        if (cur_base >= 0 && cur_len > best_len) { best_base = cur_base; best_len = cur_len; }
        if (best_len < 2) { best_base = -1; best_len = 0; }

        bool embedded_v4 = best_base == 0 &&
            (best_len == 6 || (best_len == 5 && words[5] == 0xffffu));

        std::string out;
        out.reserve(39);
        for (int i = 0; i < 8; ++i) {
            if (best_base >= 0 && i >= best_base && i < best_base + best_len) {
                if (i == best_base) out.push_back(':');
                continue;
            }
            if (i != 0) out.push_back(':');
            if (i == 6 && embedded_v4) {
                out += format_ipv4(bytes.subspan<12, 4>());
                break;
            }
            append_hex16(out, words[static_cast<std::size_t>(i)]);
        }
        if (best_base >= 0 && best_base + best_len == 8) out.push_back(':');
        return out;
    }

    auto format_ip_address(std::span<std::uint8_t const> bytes) -> std::optional<std::string> {
        if (bytes.size() == 4) return format_ipv4(bytes.first<4>());
        if (bytes.size() == 16) return format_ipv6(bytes.first<16>());
        return {};
    }

    auto split_host_port(std::string_view spec, bool strict) noexcept -> std::optional<HostPortView> {
        if (spec.empty()) return std::nullopt;
        std::string_view host, port_text;
        if (spec.front() == '[') {
            auto close = spec.find(']');
            if (close == std::string_view::npos || close <= 1 ||
                close + 1 >= spec.size() || spec[close + 1] != ':')
                return std::nullopt;
            host = spec.substr(1, close - 1);
            if (strict && (!host.contains(':') || host.contains('['))) return std::nullopt;
            port_text = spec.substr(close + 2);
        } else {
            auto colon = spec.rfind(':');
            if (colon == std::string_view::npos || colon == 0) return std::nullopt;
            if (strict && (spec.find(':') != colon || spec.contains('[') || spec.contains(']')))
                return std::nullopt;
            host = spec.substr(0, colon);
            port_text = spec.substr(colon + 1);
        }
        if (host.empty() || port_text.empty() || port_text.size() > 5 ||
            (strict && port_text.front() == '0'))
            return std::nullopt;
        for (unsigned char c : port_text)
            if (c < '0' || c > '9') return std::nullopt;
        unsigned port = 0;
        auto [end, ec] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
        if (ec != std::errc{} || end != port_text.data() + port_text.size() || !port || port > 65535u)
            return std::nullopt;
        return HostPortView{host, static_cast<std::uint16_t>(port)};
    }
}
