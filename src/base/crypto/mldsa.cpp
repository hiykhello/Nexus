module crypto.mldsa;
import boringssl;
import std;
using namespace boringssl;

namespace crypto {
    Mldsa65Seed::~Mldsa65Seed() { OPENSSL_cleanse(bytes_.data(), bytes_.size()); }
    Mldsa65Seed::Mldsa65Seed(Mldsa65Seed&& other) noexcept : bytes_(other.bytes_) {
        OPENSSL_cleanse(other.bytes_.data(), other.bytes_.size());
    }
    auto Mldsa65Seed::operator=(Mldsa65Seed&& other) noexcept -> Mldsa65Seed& {
        if (this != &other) {
            OPENSSL_cleanse(bytes_.data(), bytes_.size());
            bytes_ = other.bytes_;
            OPENSSL_cleanse(other.bytes_.data(), other.bytes_.size());
        }
        return *this;
    }

    auto Mldsa65Public::from_bytes(std::span<std::uint8_t const> encoded)
        -> std::expected<Mldsa65Public, MldsaError> {
        if (encoded.size() != mldsa65_public_key_bytes) return std::unexpected(MldsaError::invalid_key);
        CBS input;
        CBS_init(&input, encoded.data(), encoded.size());
        Mldsa65Public out;
        if (!MLDSA65_parse_public_key(&out.key_, &input)) return std::unexpected(MldsaError::invalid_key);
        out.valid_ = true;
        return out;
    }

    auto Mldsa65Public::to_bytes() const
        -> std::expected<std::array<std::uint8_t, mldsa65_public_key_bytes>, MldsaError> {
        if (!valid_) return std::unexpected(MldsaError::invalid_state);
        std::array<std::uint8_t, mldsa65_public_key_bytes> out{};
        ScopedCBB cbb;
        if (!CBB_init_fixed(cbb.get(), out.data(), out.size()) ||
            !MLDSA65_marshal_public_key(cbb.get(), &key_) || CBB_len(cbb.get()) != out.size())
            return std::unexpected(MldsaError::backend_failure);
        return out;
    }

    auto Mldsa65Public::verify(std::span<std::uint8_t const> message, std::span<std::uint8_t const> signature,
        std::span<std::uint8_t const> context) const -> std::expected<void, MldsaError> {
        if (!valid_) return std::unexpected(MldsaError::invalid_state);
        if (signature.size() != mldsa65_signature_bytes || context.size() > 255)
            return std::unexpected(MldsaError::invalid_signature);
        static constexpr std::uint8_t dummy = 0;
        auto const* msg_ptr = message.empty() ? &dummy : message.data();
        auto const* ctx_ptr = context.empty() ? nullptr : context.data();
        if (MLDSA65_verify(&key_, signature.data(), signature.size(), msg_ptr, message.size(), ctx_ptr, context.size()) != 1)
            return std::unexpected(MldsaError::invalid_signature);
        return {};
    }

    Mldsa65Private::~Mldsa65Private() { OPENSSL_cleanse(&key_, sizeof(key_)); }
    Mldsa65Private::Mldsa65Private(Mldsa65Private&& other) noexcept
        : key_(other.key_), valid_(std::exchange(other.valid_, false)) {
        OPENSSL_cleanse(&other.key_, sizeof(other.key_));
    }
    auto Mldsa65Private::operator=(Mldsa65Private&& other) noexcept -> Mldsa65Private& {
        if (this != &other) {
            OPENSSL_cleanse(&key_, sizeof(key_));
            key_ = other.key_;
            valid_ = std::exchange(other.valid_, false);
            OPENSSL_cleanse(&other.key_, sizeof(other.key_));
        }
        return *this;
    }

    auto Mldsa65Private::generate() -> std::expected<Mldsa65Keypair, MldsaError> {
        Mldsa65Keypair out;
        if (MLDSA65_generate_key(out.public_key.data(), out.seed.bytes_.data(), &out.private_key.key_) != 1)
            return std::unexpected(MldsaError::backend_failure);
        return out;
    }

    auto Mldsa65Private::from_seed(std::span<std::uint8_t const> seed)
        -> std::expected<Mldsa65Private, MldsaError> {
        if (seed.size() != mldsa65_seed_bytes) return std::unexpected(MldsaError::invalid_seed);
        Mldsa65Private out;
        if (MLDSA65_private_key_from_seed(&out.key_, seed.data(), seed.size()) != 1)
            return std::unexpected(MldsaError::backend_failure);
        return out;
    }

    auto Mldsa65Private::public_key() const
        -> std::expected<std::array<std::uint8_t, mldsa65_public_key_bytes>, MldsaError> {
        if (!valid_) return std::unexpected(MldsaError::invalid_state);
        MLDSA65_public_key pub{};
        if (MLDSA65_public_from_private(&pub, &key_) != 1) return std::unexpected(MldsaError::backend_failure);
        std::array<std::uint8_t, mldsa65_public_key_bytes> out{};
        ScopedCBB cbb;
        if (!CBB_init_fixed(cbb.get(), out.data(), out.size()) ||
            !MLDSA65_marshal_public_key(cbb.get(), &pub) || CBB_len(cbb.get()) != out.size())
            return std::unexpected(MldsaError::backend_failure);
        return out;
    }

    auto Mldsa65Private::sign(std::span<std::uint8_t const> message, std::span<std::uint8_t const> context) const
        -> std::expected<std::array<std::uint8_t, mldsa65_signature_bytes>, MldsaError> {
        if (!valid_) return std::unexpected(MldsaError::invalid_state);
        if (context.size() > 255) return std::unexpected(MldsaError::backend_failure);
        static constexpr std::uint8_t dummy = 0;
        auto const* msg_ptr = message.empty() ? &dummy : message.data();
        auto const* ctx_ptr = context.empty() ? nullptr : context.data();
        std::array<std::uint8_t, mldsa65_signature_bytes> sig{};
        if (MLDSA65_sign(sig.data(), &key_, msg_ptr, message.size(), ctx_ptr, context.size()) != 1)
            return std::unexpected(MldsaError::backend_failure);
        return sig;
    }
}
