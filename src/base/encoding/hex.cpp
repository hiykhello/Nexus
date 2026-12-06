module encoding.hex;
import std;

namespace encoding {
    auto hex_encode(std::span<std::uint8_t const> bytes) -> std::string {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (std::uint8_t b : bytes) {
            out.push_back(kHex[(b >> 4) & 0xfu]);
            out.push_back(kHex[b & 0xfu]);
        }
        return out;
    }
}
