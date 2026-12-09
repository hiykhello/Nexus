export module crypto.mldsa;
export import boringssl;
import std;
using namespace boringssl;

export namespace crypto {
    inline constexpr std::size_t mldsa65_seed_bytes = 32;
    inline constexpr std::size_t mldsa65_public_key_bytes = 1952;
    inline constexpr std::size_t mldsa65_signature_bytes = 3309;

    enum class MldsaError { invalid_seed, invalid_key, invalid_signature, invalid_state, backend_failure };

    class Mldsa65Public {
        MLDSA65_public_key key_{};
        bool valid_ = false;
        Mldsa65Public() = default;
    public:
        [[nodiscard]] static auto from_bytes(std::span<std::uint8_t const> encoded)
            -> std::expected<Mldsa65Public, MldsaError>;
        [[nodiscard]] auto to_bytes() const -> std::expected<std::array<std::uint8_t, mldsa65_public_key_bytes>, MldsaError>;
        [[nodiscard]] auto verify(std::span<std::uint8_t const> message, std::span<std::uint8_t const> signature,
            std::span<std::uint8_t const> context = {}) const -> std::expected<void, MldsaError>;
    };

    class Mldsa65Seed {
        std::array<std::uint8_t, mldsa65_seed_bytes> bytes_{};
        friend class Mldsa65Private;
    public:
        Mldsa65Seed() = default;
        ~Mldsa65Seed();
        Mldsa65Seed(Mldsa65Seed const&) = delete;
        auto operator=(Mldsa65Seed const&) -> Mldsa65Seed& = delete;
        Mldsa65Seed(Mldsa65Seed&&) noexcept;
        auto operator=(Mldsa65Seed&&) noexcept -> Mldsa65Seed&;
        [[nodiscard]] auto view() const noexcept -> std::span<std::uint8_t const, mldsa65_seed_bytes> { return bytes_; }
    };

    struct Mldsa65Keypair;

    class Mldsa65Private {
        MLDSA65_private_key key_{};
        bool valid_ = true;
        Mldsa65Private() = default;
        friend struct Mldsa65Keypair;
    public:
        ~Mldsa65Private();
        Mldsa65Private(Mldsa65Private const&) = delete;
        auto operator=(Mldsa65Private const&) -> Mldsa65Private& = delete;
        Mldsa65Private(Mldsa65Private&&) noexcept;
        auto operator=(Mldsa65Private&&) noexcept -> Mldsa65Private&;

        [[nodiscard]] static auto generate() -> std::expected<Mldsa65Keypair, MldsaError>;
        [[nodiscard]] static auto from_seed(std::span<std::uint8_t const> seed)
            -> std::expected<Mldsa65Private, MldsaError>;
        [[nodiscard]] auto public_key() const
            -> std::expected<std::array<std::uint8_t, mldsa65_public_key_bytes>, MldsaError>;
        [[nodiscard]] auto sign(std::span<std::uint8_t const> message,
            std::span<std::uint8_t const> context = {}) const
            -> std::expected<std::array<std::uint8_t, mldsa65_signature_bytes>, MldsaError>;
    };

    struct Mldsa65Keypair {
        Mldsa65Seed seed;
        std::array<std::uint8_t, mldsa65_public_key_bytes> public_key{};
        Mldsa65Private private_key;
    };
}
