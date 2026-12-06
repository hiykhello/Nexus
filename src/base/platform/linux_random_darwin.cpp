module;
#include <cstdlib>

module platform.linux_random;
import std;

namespace platform {
    auto secure_random(std::span<std::byte> bytes) noexcept -> std::expected<void, std::error_code> {
        if (bytes.empty()) return {};
        ::arc4random_buf(bytes.data(), bytes.size());
        return {};
    }
}
