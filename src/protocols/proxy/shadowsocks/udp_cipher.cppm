export module shadowsocks.udp_cipher;
import std;
import crypto.aead_context;
import shadowsocks.key;

export namespace shadowsocks {
    enum class UdpCipherError { invalid_key, invalid_length, authentication, crypto };
    struct UdpPlaintext {
        std::array<std::uint8_t,16> separate_header;
        std::vector<std::uint8_t> body;
    };
    struct UdpOpened {
        std::array<std::uint8_t,16> separate_header{};
        std::size_t body_size=0;
    };
    inline constexpr auto udp_cipher_overhead(CipherMethod method) noexcept -> std::size_t {
        return method==CipherMethod::chacha20 ? 56 : 32;
    }

    // Reusable per-PSK cryptographic state for SS-2022 UDP.
    // Holds pre-expanded AES-128/256 ECB encrypt+decrypt schedules (for AES-GCM)
    // or a pre-initialized XChaCha20-Poly1305 AEAD context. Cleansed on destruction.
    class UdpPskState {
        std::array<std::uint8_t,32> psk_{};
        std::size_t psk_size_=0;
        CipherMethod method_=CipherMethod::aes;
        AesBlockKey aes_header_{};
        crypto::AeadContext chacha_aead_{};
        bool valid_=false;
    public:
        UdpPskState() noexcept = default;
        ~UdpPskState();
        UdpPskState(UdpPskState const&) = delete;
        auto operator=(UdpPskState const&) -> UdpPskState& = delete;
        UdpPskState(UdpPskState&&) = delete;
        auto operator=(UdpPskState&&) -> UdpPskState& = delete;

        [[nodiscard]] auto valid() const noexcept -> bool { return valid_; }
        [[nodiscard]] auto method() const noexcept -> CipherMethod { return method_; }
        [[nodiscard]] auto key() const noexcept -> std::span<std::uint8_t const> { return std::span{psk_}.first(psk_size_); }
        [[nodiscard]] auto matches(std::span<std::uint8_t const> psk) const noexcept -> bool;
        auto clear() noexcept -> void;
        [[nodiscard]] auto reset(std::span<std::uint8_t const> psk, CipherMethod method=CipherMethod::aes) noexcept
            -> std::expected<void,UdpCipherError>;

        [[nodiscard]] auto encrypt_header(std::span<std::uint8_t const,16> in,
            std::span<std::uint8_t,16> out) const noexcept -> bool;
        [[nodiscard]] auto decrypt_header(std::span<std::uint8_t const,16> in,
            std::span<std::uint8_t,16> out) const noexcept -> bool;
        [[nodiscard]] auto init_session_aead(std::span<std::uint8_t const,8> session_id,
            crypto::AeadContext& out) const noexcept -> std::expected<void,UdpCipherError>;
        [[nodiscard]] auto chacha_aead() const noexcept -> crypto::AeadContext const& { return chacha_aead_; }
    };

    // Zero-allocation span-based seal/open helpers.
    [[nodiscard]] auto seal_udp_into(UdpPskState const& state,
        std::span<std::uint8_t const,16> separate_header, std::span<std::uint8_t const> body,
        std::span<std::uint8_t> output, crypto::AeadContext const* session_aead=nullptr,
        std::span<std::array<std::uint8_t,32> const> identities={}) noexcept
        -> std::expected<std::size_t,UdpCipherError>;
    [[nodiscard]] auto seal_udp_into(std::span<std::uint8_t const> psk,
        std::span<std::uint8_t const,16> separate_header, std::span<std::uint8_t const> body,
        std::span<std::uint8_t> output, CipherMethod method=CipherMethod::aes,
        std::span<std::array<std::uint8_t,32> const> identities={}) noexcept
        -> std::expected<std::size_t,UdpCipherError>;

    [[nodiscard]] auto open_udp_into(UdpPskState const& state, std::span<std::uint8_t const> packet,
        std::span<std::uint8_t> body_output, crypto::AeadContext const* session_aead=nullptr) noexcept
        -> std::expected<UdpOpened,UdpCipherError>;
    [[nodiscard]] auto open_udp_into(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> packet,
        std::span<std::uint8_t> body_output, CipherMethod method=CipherMethod::aes) noexcept
        -> std::expected<UdpOpened,UdpCipherError>;

    [[nodiscard]] auto open_udp_aes_body_into(UdpPskState const& state,
        std::array<std::uint8_t,16> header, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> body_output, crypto::AeadContext const* session_aead=nullptr) noexcept
        -> std::expected<UdpOpened,UdpCipherError>;
    [[nodiscard]] auto open_udp_aes_body_into(std::span<std::uint8_t const> psk,
        std::array<std::uint8_t,16> header, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> body_output) noexcept
        -> std::expected<UdpOpened,UdpCipherError>;

    // The owner enforces unique session/packet IDs and authenticates all
    // fields before changing replay or session state.
    [[nodiscard]] auto seal_udp(std::span<std::uint8_t const> psk,
        std::span<std::uint8_t const,16> separate_header, std::span<std::uint8_t const> body,
        CipherMethod method=CipherMethod::aes,
        std::span<std::array<std::uint8_t,32> const> identities={}) -> std::expected<std::vector<std::uint8_t>,UdpCipherError>;
    // No decrypted header or body is returned if AEAD authentication fails.
    [[nodiscard]] auto open_udp(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> packet,
                               CipherMethod method=CipherMethod::aes)
        -> std::expected<UdpPlaintext,UdpCipherError>;
    [[nodiscard]] auto open_udp_aes_body(std::span<std::uint8_t const> psk,
        std::array<std::uint8_t,16> header,std::span<std::uint8_t const> ciphertext)
        -> std::expected<UdpPlaintext,UdpCipherError>;
}
