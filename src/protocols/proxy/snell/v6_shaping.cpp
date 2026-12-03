module snell.v6_profile;
import std;
import snell.record;

namespace snell::v6 {
    namespace {
        constexpr std::uint64_t golden_gamma = 0x9e3779b97f4a7c15ULL;
        constexpr std::uint64_t coef_b = 0x589965cc75374cc3ULL;
        constexpr std::uint64_t add_b = 0x33a213ec50ffe2e9ULL;
        constexpr std::uint64_t coef_a = 0xe7037ed1a0b428dbULL;
        constexpr std::uint64_t add_a = 0x8f3907f7b2b80c35ULL;
        constexpr std::uint64_t salt_ns_xor = 0xdaa66d2c7ddf743fULL;
        constexpr std::uint32_t mix_handshake_domain = 0x51a7;

        constexpr std::uint32_t label_padding = 0;
        constexpr std::uint32_t label_bit_percent = 1;
        constexpr std::uint32_t label_motif = 2;
        constexpr std::uint32_t label_mix_offset = 3;

        constexpr std::array<std::uint8_t, 128> bit_rotate_table = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
            0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
            0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
            0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
            0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
            0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
            0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
        };

        constexpr auto splitmix64(std::uint64_t x) noexcept -> std::uint64_t {
            x ^= x >> 30;
            x *= 0xbf58476d1ce4e5b9ULL;
            x ^= x >> 27;
            x *= 0x94d049bb133111ebULL;
            x ^= x >> 31;
            return x;
        }

        constexpr auto prf32_fold(std::uint64_t ns, std::uint32_t label, std::uint64_t a, std::uint64_t b) noexcept
            -> std::uint32_t {
            std::uint64_t const x = ns ^ (b * coef_b + add_b) ^ (static_cast<std::uint64_t>(label) * golden_gamma) ^ (a * coef_a + add_a);
            std::uint64_t const y = splitmix64(x);
            return static_cast<std::uint32_t>(y ^ (y >> 32));
        }

        constexpr auto pick(std::uint32_t raw, int lo, int hi) noexcept -> int {
            return lo + static_cast<int>(static_cast<std::uint64_t>(raw) % (static_cast<std::uint64_t>(hi - lo) + 1ULL));
        }

        constexpr auto pick_u32(std::uint32_t raw, std::uint32_t lo, std::uint32_t hi) noexcept -> std::uint32_t {
            return lo + raw % (hi - lo + 1u);
        }

        constexpr auto salt_shuffle_prf(std::uint64_t ns_salt, std::uint32_t domain, std::uint32_t index) noexcept
            -> std::uint32_t {
            std::uint64_t const rdx = static_cast<std::uint64_t>(index) * coef_b + add_b;
            std::uint64_t const rdi = ns_salt ^ salt_ns_xor;
            std::uint64_t const rsi = static_cast<std::uint64_t>(domain) * coef_a + add_a;
            std::uint64_t const y = splitmix64((rdx ^ rdi) ^ rsi);
            return static_cast<std::uint32_t>(y ^ (y >> 32));
        }

        auto shuffle_perm(std::uint64_t ns_salt, std::uint8_t rounds, std::size_t length, std::span<std::uint8_t> out) noexcept -> void {
            for (std::size_t i = 0; i < length; ++i) out[i] = static_cast<std::uint8_t>(i);
            if (length == 0) return;
            std::uint32_t const count = rounds == 0 ? 1u : static_cast<std::uint32_t>(rounds);
            for (std::uint32_t round = 0; round < count; ++round) {
                std::uint32_t const domain = mix_handshake_domain + round;
                for (std::size_t i = 0; i < length; ++i) {
                    std::uint64_t const raw = salt_shuffle_prf(ns_salt, domain, static_cast<std::uint32_t>(i));
                    std::size_t const j = i + static_cast<std::size_t>(raw % static_cast<std::uint64_t>(length - i));
                    std::swap(out[i], out[j]);
                }
            }
        }

        constexpr auto salt_mask(std::uint64_t ns_salt, std::uint8_t mix_stride, std::uint32_t index) noexcept
            -> std::uint8_t {
            auto const prf = prf32_fold(ns_salt, label_motif, mix_handshake_domain, index);
            return static_cast<std::uint8_t>(
                static_cast<std::uint8_t>(static_cast<std::uint8_t>(index) * mix_stride) ^ static_cast<std::uint8_t>(prf));
        }
    }

    auto Profile::fill_padding(std::uint32_t seq, std::span<std::uint8_t> output) const noexcept -> void {
        if (output.empty()) return;
        ns_.prf_bytes(label_padding, seq, output);
        switch (p_.generator) {
            case 0: {
                auto const bit_count = pick_u32(ns_.prf32(label_bit_percent, seq, 0), p_.bit_min, p_.bit_max);
                int rotate = 1;
                if (int const scaled = static_cast<int>(bit_count) * 8; scaled > 0x31) {
                    rotate = scaled <= 0x02ed ? (scaled + 0x32) / 100 : 7;
                }
                int const table_row = std::max(rotate, 1);
                for (std::size_t i = 0; i < output.size(); ++i) {
                    auto const value = output[i];
                    auto const raw = static_cast<std::uint8_t>(static_cast<std::size_t>(value) + i);
                    auto const table_value = bit_rotate_table[static_cast<std::size_t>(table_row) * 16u + ((raw ^ value) & 0x0fu)];
                    output[i] = std::rotl(table_value, static_cast<int>((raw ^ (value >> 4)) & 7u));
                }
                break;
            }
            case 1: {
                int const total_weight = p_.g1 + p_.g2 + p_.g3;
                for (std::size_t i = 0; i < output.size(); ++i) {
                    auto const value = output[i];
                    int const bucket = static_cast<int>(value) % total_weight;
                    if (bucket < p_.g1) {
                        output[i] = static_cast<std::uint8_t>(pick(static_cast<std::uint8_t>(static_cast<std::size_t>(value) + i), 0x20, 0x7e));
                    } else if (bucket < p_.g1 + p_.g2) {
                        output[i] = static_cast<std::uint8_t>(pick(static_cast<std::uint8_t>(static_cast<std::size_t>(value) ^ i), 0x80, 0xbf));
                    } else {
                        output[i] = static_cast<std::uint8_t>(pick(static_cast<std::uint8_t>(static_cast<std::size_t>(value) + i * 7u), 0xc0, 0xff));
                    }
                }
                break;
            }
            case 2: {
                for (std::size_t i = 0; i < output.size(); ++i) {
                    auto const value = output[i];
                    int const low = (static_cast<int>(value & 0x0fu) + p_.g4 + static_cast<int>(i & 1u)) % 10;
                    int const high = (static_cast<int>(value) + static_cast<int>((i & 3u) << 4) + 0x30) & 0xf0;
                    output[i] = static_cast<std::uint8_t>(high | low);
                }
                break;
            }
            case 3: {
                std::array<std::uint8_t, 32> motif{};
                ns_.prf_bytes(label_motif, seq, motif);
                int const motif_len = p_.g5 == 0 ? 4 : p_.g5 * 4;
                int const period = std::max(p_.g6, 5);
                int block_off = 0, motif_off = 0;
                for (std::size_t i = 0; i < output.size(); ++i) {
                    auto const value = output[i];
                    if (block_off < period - 3) {
                        auto const step = static_cast<std::uint8_t>(static_cast<std::size_t>(p_.g5 + 3) * i);
                        output[i] = static_cast<std::uint8_t>(step ^ motif[static_cast<std::size_t>(motif_off) % motif.size()]);
                    } else if (block_off < period - 1) {
                        output[i] = static_cast<std::uint8_t>(0x30 | (static_cast<int>(value) % 10));
                    }
                    if (++block_off == period) block_off = 0;
                    if (++motif_off == motif_len) motif_off = 0;
                }
                break;
            }
        }
    }

    auto Profile::write_salt_block(
        std::span<std::uint8_t const, salt_len> salt, std::span<std::uint8_t> block) const noexcept -> void {
        std::array<std::uint8_t, max_salt_block_len> perm{};
        auto const len = std::min(block.size(), perm.size());
        shuffle_perm(ns_.salt, static_cast<std::uint8_t>(p_.mix_rounds_handshake), len, perm);
        for (std::size_t i = 0; i < salt_len && i < len; ++i) {
            block[perm[i]] = static_cast<std::uint8_t>(
                salt_mask(ns_.salt, static_cast<std::uint8_t>(p_.mix_stride_handshake), static_cast<std::uint32_t>(i)) ^ salt[i]);
        }
    }

    auto Profile::extract_salt(View block) const noexcept -> std::array<std::uint8_t, salt_len> {
        std::array<std::uint8_t, max_salt_block_len> perm{};
        auto const len = std::min(block.size(), perm.size());
        shuffle_perm(ns_.salt, static_cast<std::uint8_t>(p_.mix_rounds_handshake), len, perm);
        std::array<std::uint8_t, salt_len> out{};
        for (std::size_t i = 0; i < salt_len && i < len; ++i) {
            out[i] = static_cast<std::uint8_t>(
                salt_mask(ns_.salt, static_cast<std::uint8_t>(p_.mix_stride_handshake), static_cast<std::uint32_t>(i)) ^ block[perm[i]]);
        }
        return out;
    }

    auto Profile::mix_fixed_stride(
        std::uint32_t round, std::span<std::uint8_t> padding,
        std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void {
        auto const stride = static_cast<std::size_t>(std::max(p_.mix_stride + static_cast<int>(round % 3u), 1));
        if (stride == 1) {
            for (std::size_t i = 0; i < n; ++i) std::swap(padding[i], payload_cipher[i]);
            return;
        }
        for (std::size_t off = static_cast<std::size_t>(p_.mix_offset_base) % stride; off < n; off += stride)
            std::swap(padding[off], payload_cipher[off]);
    }

    auto Profile::mix_alternating_block(
        std::uint32_t round, std::span<std::uint8_t> padding,
        std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void {
        auto const block = static_cast<std::size_t>(p_.mix_block);
        for (std::size_t off = static_cast<std::size_t>(round & 1u) * block; off + block <= n; off += block * 2u)
            for (std::size_t i = off; i < off + block; ++i) std::swap(padding[i], payload_cipher[i]);
    }

    auto Profile::mix_prf_stride(
        std::uint32_t seq, std::uint32_t round, std::span<std::uint8_t> padding,
        std::span<std::uint8_t> payload_cipher, std::size_t n) const noexcept -> void {
        auto const stride = static_cast<std::size_t>(std::max(p_.mix_stride + static_cast<int>(round % 3u), 1));
        auto const prf = static_cast<std::uint64_t>(ns_.prf32(label_mix_offset, seq, round));
        auto off = static_cast<std::size_t>((prf + static_cast<std::uint64_t>(p_.mix_offset_base)) % static_cast<std::uint64_t>(stride));
        if (stride == 1) {
            for (std::size_t i = 0; i < n; ++i) std::swap(padding[i], payload_cipher[i]);
            return;
        }
        for (; off < n; off += stride) std::swap(padding[off], payload_cipher[off]);
    }

    auto Profile::mix_padding_payload(
        std::uint32_t seq, std::span<std::uint8_t> padding,
        std::span<std::uint8_t> payload_cipher) const noexcept -> void {
        auto const n = std::min(padding.size(), payload_cipher.size());
        if (n == 0) return;
        for (std::uint32_t round = 0; round < p_.mix_rounds; ++round) {
            switch (p_.mix_mode) {
                case 0: mix_fixed_stride(round, padding, payload_cipher, n); break;
                case 1: mix_alternating_block(round, padding, payload_cipher, n); break;
                case 2: mix_prf_stride(seq, round, padding, payload_cipher, n); break;
            }
        }
    }
}
