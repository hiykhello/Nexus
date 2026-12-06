export module platform.linux_random;
import std;

export namespace platform {
    namespace linux_random_abi {
        inline constexpr unsigned int nonblocking_flag = 1;
    }

    // Never blocks on POSIX when backed by kernel CSPRNG / nonblocking entropy.
    // Any OS failure or zero read is returned to the caller.
    [[nodiscard]] auto secure_random(std::span<std::byte> bytes) noexcept -> std::expected<void, std::error_code>;
}
