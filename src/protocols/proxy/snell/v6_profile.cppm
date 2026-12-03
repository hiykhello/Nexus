export module snell.v6_profile;
import std;
import crypto;
import snell.record;

export namespace snell::v6 {
    enum class Mode : std::uint8_t {
        default_shaped,
        unshaped,
        unsafe_raw,
    };

    constexpr std::size_t max_payload = 0xffff;
    constexpr std::size_t min_psk_len = 12;
    constexpr std::size_t max_psk_len = 255;
    constexpr std::size_t salt_len = 16;
    constexpr std::size_t nonce_len = 12;
    constexpr std::size_t tag_len = 16;
    constexpr std::size_t header_plain_len = 7;
    constexpr std::size_t header_cipher_len = header_plain_len + tag_len;
    constexpr std::size_t max_salt_block_len = salt_len + 0x80;

    [[nodiscard]] auto parse_mode(std::string_view name) noexcept -> std::expected<Mode, Error>;
    [[nodiscard]] auto mode_name(Mode mode) noexcept -> std::string_view;
    [[nodiscard]] auto valid_psk(View psk) noexcept -> bool;

    // Deterministic traffic-shaping profile derived from PSK via BLAKE2b-256 and SplitMix64,
    // matching Surge 6.7.0 / snell-server v6.0.0 / sing-snell v6 byte-for-byte.
    class Profile {
        struct Namespaces {
            std::uint64_t profile = 0, prefix = 0, motif = 0, salt = 0, mix = 0, chunk = 0, write = 0;

            [[nodiscard]] auto for_label(std::uint32_t label) const noexcept -> std::uint64_t;
            [[nodiscard]] auto prf32(std::uint32_t label, std::uint32_t a, std::uint32_t b) const noexcept -> std::uint32_t;
            [[nodiscard]] auto prf_static(std::uint32_t label, std::uint32_t domain) const noexcept -> std::uint32_t;
            auto prf_bytes(std::uint32_t label, std::uint32_t a, std::span<std::uint8_t> output) const noexcept -> void;
        };

        struct Params {
            std::uint32_t generator = 0, pad_count = 0, pad_interval = 0, bit_min = 0, bit_max = 0;
            std::uint32_t mix_mode = 0, mix_rounds = 0, chunk_policy = 0, write_policy = 0, write_first = 0;
            std::uint32_t mix_rounds_handshake = 0;
            int pad_min = 0, pad_max = 0, small_limit = 0, prefix_min_record = 0, prefix_max_record = 0;
            int mix_stride = 0, mix_offset_base = 0, mix_block = 0;
            int chunk_initial = 0, first_record_cap = 0, chunk_max = 0, chunk_step = 0, chunk_jitter = 0;
            int idle_reset_sec = 0, write_jitter = 0, write_jitter_pct = 0;
            int g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0;
            int salt_block_len = 0, mix_stride_handshake = 0, record_prefix_max = 0, pad_max_headroom = 0;
            std::array<int, 8> chunk_buckets{}, write_buckets{}, write_seq{};
        };

        Namespaces ns_{};
        Params p_{};

        [[nodiscard]] auto write_target(std::uint32_t seq, int frame_len) const noexcept -> int;
        [[nodiscard]] auto first_record_padding_len(
            int padding_len, int prefix_len, int salt_prefix_len, int payload_len) const noexcept -> int;
        auto mix_fixed_stride(
            std::uint32_t round, std::span<std::uint8_t> padding,
            std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void;
        auto mix_alternating_block(
            std::uint32_t round, std::span<std::uint8_t> padding,
            std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void;
        auto mix_prf_stride(
            std::uint32_t seq, std::uint32_t round, std::span<std::uint8_t> padding,
            std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void;

        auto cleanse_namespaces() noexcept -> void {
            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&ns_), sizeof(ns_)));
        }

    public:
        Profile() = default;
        ~Profile() { cleanse_namespaces(); }
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;
        Profile(Profile&& other) noexcept : ns_(other.ns_), p_(other.p_) { other.cleanse_namespaces(); }
        auto operator=(Profile&& other) noexcept -> Profile& {
            if (this != &other) {
                cleanse_namespaces();
                ns_ = other.ns_;
                p_ = other.p_;
                other.cleanse_namespaces();
            }
            return *this;
        }

        [[nodiscard]] static auto derive(View psk) -> std::expected<Profile, Error>;

        [[nodiscard]] auto salt_block_len() const noexcept -> std::size_t { return static_cast<std::size_t>(p_.salt_block_len); }
        [[nodiscard]] auto record_prefix_max() const noexcept -> std::size_t { return static_cast<std::size_t>(p_.record_prefix_max); }
        [[nodiscard]] auto pad_max_headroom() const noexcept -> std::size_t { return static_cast<std::size_t>(p_.pad_max_headroom); }
        [[nodiscard]] auto chunk_initial() const noexcept -> int { return p_.chunk_initial; }
        [[nodiscard]] auto first_record_cap() const noexcept -> int { return p_.first_record_cap; }
        [[nodiscard]] auto chunk_max() const noexcept -> int { return p_.chunk_max; }
        [[nodiscard]] auto idle_reset_sec() const noexcept -> int { return p_.idle_reset_sec; }
        [[nodiscard]] auto generator() const noexcept -> std::uint32_t { return p_.generator; }
        [[nodiscard]] auto mix_mode() const noexcept -> std::uint32_t { return p_.mix_mode; }

        [[nodiscard]] auto record_prefix_len(std::uint32_t seq) const noexcept -> std::size_t;
        [[nodiscard]] auto chunk_payload_limit(std::uint32_t seq, int chunk_size) const noexcept -> int;
        [[nodiscard]] auto next_chunk_size(int chunk_size) const noexcept -> int;
        [[nodiscard]] auto padding_len(
            std::uint32_t seq, std::size_t payload_len, std::size_t prefix_len,
            std::size_t salt_prefix_len, std::size_t total_len) const noexcept -> std::size_t;

        auto fill_padding(std::uint32_t seq, std::span<std::uint8_t> output) const noexcept -> void;
        auto write_salt_block(std::span<std::uint8_t const, salt_len> salt, std::span<std::uint8_t> block) const noexcept -> void;
        [[nodiscard]] auto extract_salt(View block) const noexcept -> std::array<std::uint8_t, salt_len>;
        auto mix_padding_payload(
            std::uint32_t seq, std::span<std::uint8_t> padding,
            std::span<std::uint8_t> payload_cipher) const noexcept -> void;
    };
}
