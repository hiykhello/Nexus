module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif

module platform.linux_random;
import std;

namespace platform {
    auto secure_random(std::span<std::byte> bytes) noexcept -> std::expected<void, std::error_code> {
        if (bytes.empty()) return {};
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            auto chunk = std::min<std::size_t>(bytes.size() - offset, 0x40000000u);
            auto status = ::BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(bytes.data() + offset),
                static_cast<ULONG>(chunk), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (!BCRYPT_SUCCESS(status))
                return std::unexpected(std::error_code(static_cast<int>(status), std::system_category()));
            offset += chunk;
        }
        return {};
    }
}
