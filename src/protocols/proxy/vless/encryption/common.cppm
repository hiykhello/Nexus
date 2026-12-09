export module vless.encryption_common;
import std;
import blake3;
import boringssl;
import crypto;
import crypto.aead_context;
export import vless.encryption_config;

export namespace vless::encryption {
    inline constexpr std::array<std::uint8_t, 12> kMaxNonce{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    inline constexpr std::size_t kMaxChunkPlaintext = 8192;
    inline constexpr std::size_t kHeaderBytes = 5;
    inline constexpr std::size_t kTagBytes = 16;
    inline constexpr std::size_t kMaxRecordCiphertext = 16640;

    [[nodiscard]] inline auto blake3_sum256(std::span<std::uint8_t const> input) noexcept
        -> std::array<std::uint8_t, 32> {
        blake3::blake3_hasher hasher{};
        blake3::blake3_hasher_init(&hasher);
        if (!input.empty()) blake3::blake3_hasher_update(&hasher, input.data(), input.size());
        std::array<std::uint8_t, 32> out{};
        blake3::blake3_hasher_finalize(&hasher, out.data(), out.size());
        return out;
    }

    [[nodiscard]] inline auto blake3_derive_key(std::span<std::uint8_t const> context,
        std::span<std::uint8_t const> key_material) noexcept -> std::array<std::uint8_t, 32> {
        static constexpr std::uint8_t dummy = 0;
        blake3::blake3_hasher hasher{};
        blake3::blake3_hasher_init_derive_key_raw(
            &hasher, context.empty() ? static_cast<void const*>(&dummy) : context.data(), context.size());
        if (!key_material.empty())
            blake3::blake3_hasher_update(&hasher, key_material.data(), key_material.size());
        std::array<std::uint8_t, 32> out{};
        blake3::blake3_hasher_finalize(&hasher, out.data(), out.size());
        return out;
    }

    [[nodiscard]] inline auto encode_length(std::size_t n) noexcept -> std::array<std::uint8_t, 2> {
        return {static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n & 0xffu)};
    }

    [[nodiscard]] inline auto decode_length(std::span<std::uint8_t const> b) noexcept -> std::size_t {
        return (std::size_t{b[0]} << 8) | std::size_t{b[1]};
    }

    inline auto encode_header(std::span<std::uint8_t> h, std::size_t l) noexcept -> void {
        h[0] = 23;
        h[1] = 3;
        h[2] = 3;
        h[3] = static_cast<std::uint8_t>(l >> 8);
        h[4] = static_cast<std::uint8_t>(l & 0xffu);
    }

    [[nodiscard]] inline auto decode_header(std::span<std::uint8_t const> h) noexcept -> std::optional<std::size_t> {
        if (h.size() < 5 || h[0] != 23 || h[1] != 3 || h[2] != 3) return std::nullopt;
        auto l = (std::size_t{h[3]} << 8) | std::size_t{h[4]};
        if (l < 17 || l > kMaxRecordCiphertext) return std::nullopt;
        return l;
    }

    [[nodiscard]] inline auto rand_between(std::int64_t a, std::int64_t b) noexcept -> std::int64_t {
        auto lo = std::min(a, b);
        auto hi = std::max(a, b);
        if (lo == hi) return lo;
        std::array<std::uint8_t, 8> raw{};
        if (!crypto::random_bytes(raw)) return lo;
        std::uint64_t v = 0;
        for (auto byte : raw) v = (v << 8) | byte;
        auto span = static_cast<std::uint64_t>(hi - lo) + 1u;
        return lo + static_cast<std::int64_t>(v % span);
    }

    // Standard AES-256-CTR (128-bit big-endian counter) keyed with BLAKE3_DeriveKey("VLESS", key).
    class Aes256Ctr {
        boringssl::AES_KEY aes_{};
        std::array<std::uint8_t, 16> counter_{};
        std::array<std::uint8_t, 16> keystream_{};
        std::size_t used_ = 16;
        bool active_ = false;

        auto next_block() noexcept -> void {
            boringssl::AES_encrypt(counter_.data(), keystream_.data(), &aes_);
            for (int i = 15; i >= 0; --i) {
                if (++counter_[static_cast<std::size_t>(i)] != 0) break;
            }
            used_ = 0;
        }

    public:
        Aes256Ctr() noexcept = default;
        ~Aes256Ctr() {
            boringssl::OPENSSL_cleanse(&aes_, sizeof(aes_));
            crypto::cleanse(counter_);
            crypto::cleanse(keystream_);
        }
        Aes256Ctr(Aes256Ctr const&) = delete;
        auto operator=(Aes256Ctr const&) -> Aes256Ctr& = delete;
        Aes256Ctr(Aes256Ctr&& other) noexcept
            : aes_(other.aes_), counter_(other.counter_), keystream_(other.keystream_),
              used_(other.used_), active_(std::exchange(other.active_, false)) {
            boringssl::OPENSSL_cleanse(&other.aes_, sizeof(other.aes_));
            crypto::cleanse(other.counter_);
            crypto::cleanse(other.keystream_);
        }
        auto operator=(Aes256Ctr&& other) noexcept -> Aes256Ctr& {
            if (this != &other) {
                boringssl::OPENSSL_cleanse(&aes_, sizeof(aes_));
                crypto::cleanse(counter_);
                crypto::cleanse(keystream_);
                aes_ = other.aes_;
                counter_ = other.counter_;
                keystream_ = other.keystream_;
                used_ = other.used_;
                active_ = std::exchange(other.active_, false);
                boringssl::OPENSSL_cleanse(&other.aes_, sizeof(other.aes_));
                crypto::cleanse(other.counter_);
                crypto::cleanse(other.keystream_);
            }
            return *this;
        }

        [[nodiscard]] static auto create(std::span<std::uint8_t const> key,
            std::span<std::uint8_t const> iv) noexcept -> std::optional<Aes256Ctr> {
            if (iv.size() != 16) return std::nullopt;
            static constexpr std::array<std::uint8_t, 5> kCtx{'V', 'L', 'E', 'S', 'S'};
            auto derived = blake3_derive_key(kCtx, key);
            struct Wipe { std::array<std::uint8_t, 32>& d; ~Wipe() { crypto::cleanse(d); } } wipe{derived};
            Aes256Ctr out;
            if (boringssl::AES_set_encrypt_key(derived.data(), 256, &out.aes_) != 0) return std::nullopt;
            std::ranges::copy(iv, out.counter_.begin());
            out.used_ = 16;
            out.active_ = true;
            return out;
        }

        [[nodiscard]] auto active() const noexcept -> bool { return active_; }

        auto xor_in_place(std::span<std::uint8_t> data) noexcept -> void {
            if (!active_) return;
            for (auto& byte : data) {
                if (used_ == 16) next_block();
                byte ^= keystream_[used_++];
            }
        }
    };

    class VlessAead {
        crypto::AeadContext ctx_;
        std::array<std::uint8_t, 12> nonce_{};
        bool use_aes_ = true;
        bool active_ = false;

        auto increase_nonce() noexcept -> std::span<std::uint8_t const, 12> {
            for (int i = 11; i >= 0; --i) {
                if (++nonce_[static_cast<std::size_t>(i)] != 0) break;
            }
            return nonce_;
        }

    public:
        VlessAead() noexcept = default;
        VlessAead(VlessAead const&) = delete;
        auto operator=(VlessAead const&) -> VlessAead& = delete;

        [[nodiscard]] auto reset(std::span<std::uint8_t const> ctx, std::span<std::uint8_t const> key,
            bool use_aes) noexcept -> bool {
            auto derived = blake3_derive_key(ctx, key);
            struct Wipe { std::array<std::uint8_t, 32>& d; ~Wipe() { crypto::cleanse(d); } } wipe{derived};
            auto algo = use_aes ? crypto::Aead::aes_256_gcm : crypto::Aead::chacha20_poly1305;
            if (!ctx_.reset(algo, derived)) return false;
            nonce_.fill(0);
            use_aes_ = use_aes;
            active_ = true;
            return true;
        }

        [[nodiscard]] auto active() const noexcept -> bool { return active_; }
        [[nodiscard]] auto at_max_nonce() const noexcept -> bool { return nonce_ == kMaxNonce; }

        [[nodiscard]] auto seal_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> plaintext,
            std::span<std::uint8_t const> aad = {},
            std::optional<std::span<std::uint8_t const, 12>> explicit_nonce = {}) noexcept
            -> std::optional<std::size_t> {
            if (!active_) return std::nullopt;
            auto n = explicit_nonce ? *explicit_nonce : increase_nonce();
            auto res = ctx_.seal_to(out, n, plaintext, aad);
            if (!res) return std::nullopt;
            return *res;
        }

        [[nodiscard]] auto open_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> ciphertext,
            std::span<std::uint8_t const> aad = {},
            std::optional<std::span<std::uint8_t const, 12>> explicit_nonce = {}) noexcept
            -> std::optional<std::size_t> {
            if (!active_) return std::nullopt;
            auto n = explicit_nonce ? *explicit_nonce : increase_nonce();
            auto res = ctx_.open_to(out, n, ciphertext, aad);
            if (!res) return std::nullopt;
            return *res;
        }
    };

    // Exact Xray-core XorConn framing state machine for XorMode::random:
    // masks every 5-byte TLS record header on the wire using AES-256-CTR.
    struct XorWireState {
        std::optional<Aes256Ctr> out_ctr;
        std::optional<Aes256Ctr> in_ctr;
        std::size_t out_skip = 0;
        std::size_t in_skip = 0;
        std::array<std::uint8_t, 5> out_hdr{};
        std::size_t out_hdr_len = 0;
        std::array<std::uint8_t, 5> in_hdr{};
        std::size_t in_hdr_len = 0;

        auto mask_outbound(std::span<std::uint8_t> data) noexcept -> void {
            auto p = data;
            while (!p.empty()) {
                if (p.size() <= out_skip) {
                    out_skip -= p.size();
                    return;
                }
                p = p.subspan(out_skip);
                out_skip = 0;
                if (!out_ctr) return;
                auto need = 5 - out_hdr_len;
                if (p.size() < need) {
                    std::ranges::copy(p, out_hdr.begin() + static_cast<std::ptrdiff_t>(out_hdr_len));
                    out_hdr_len += p.size();
                    out_ctr->xor_in_place(p);
                    return;
                }
                std::copy_n(p.begin(), need, out_hdr.begin() + static_cast<std::ptrdiff_t>(out_hdr_len));
                out_skip = decode_header(out_hdr).value_or(0);
                out_hdr_len = 0;
                out_ctr->xor_in_place(p.first(need));
                p = p.subspan(need);
            }
        }

        auto unmask_inbound(std::span<std::uint8_t> data) noexcept -> void {
            auto p = data;
            while (!p.empty()) {
                if (p.size() <= in_skip) {
                    in_skip -= p.size();
                    return;
                }
                p = p.subspan(in_skip);
                in_skip = 0;
                if (!in_ctr) return;
                auto need = 5 - in_hdr_len;
                if (p.size() < need) {
                    in_ctr->xor_in_place(p);
                    std::ranges::copy(p, in_hdr.begin() + static_cast<std::ptrdiff_t>(in_hdr_len));
                    in_hdr_len += p.size();
                    return;
                }
                in_ctr->xor_in_place(p.first(need));
                std::copy_n(p.begin(), need, in_hdr.begin() + static_cast<std::ptrdiff_t>(in_hdr_len));
                in_skip = decode_header(in_hdr).value_or(0);
                in_hdr_len = 0;
                p = p.subspan(need);
            }
        }
    };

    struct GeneratedPadding {
        std::size_t total_length = 0;
        std::vector<std::size_t> lens;
        std::vector<std::chrono::milliseconds> gaps;
    };

    [[nodiscard]] inline auto create_padding(PaddingPolicy const& policy) -> GeneratedPadding {
        static constexpr std::array<PaddingSpec, 2> kDefaultLens{{{100, 111, 1111}, {50, 0, 3333}}};
        static constexpr std::array<PaddingSpec, 1> kDefaultGaps{{{75, 0, 111}}};
        auto lens = policy.lens.empty() ? std::span<PaddingSpec const>{kDefaultLens}
                                        : std::span<PaddingSpec const>{policy.lens};
        auto gaps = policy.lens.empty() ? std::span<PaddingSpec const>{kDefaultGaps}
                                        : std::span<PaddingSpec const>{policy.gaps};
        GeneratedPadding out;
        out.lens.reserve(lens.size());
        for (auto const& y : lens) {
            std::size_t l = 0;
            if (y.probability >= static_cast<int>(rand_between(0, 100)))
                l = static_cast<std::size_t>(std::max<std::int64_t>(0, rand_between(y.min_value, y.max_value)));
            out.lens.push_back(l);
            out.total_length += l;
        }
        out.gaps.reserve(gaps.size());
        for (auto const& y : gaps) {
            std::int64_t g = 0;
            if (y.probability >= static_cast<int>(rand_between(0, 100)))
                g = std::max<std::int64_t>(0, rand_between(y.min_value, y.max_value));
            out.gaps.emplace_back(g);
        }
        return out;
    }
}
