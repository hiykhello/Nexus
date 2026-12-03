module snell.v6_profile;
import std;
import crypto;
import snell.record;

namespace snell::v6 {
    namespace {
        constexpr std::uint64_t golden_gamma = 0x9e3779b97f4a7c15ULL;
        constexpr std::uint64_t domain_mul = 0xd6e8feb86659fd93ULL;
        constexpr std::uint64_t namespace_add = 0xa0761d6478bd642fULL;
        constexpr std::uint64_t coef_b = 0x589965cc75374cc3ULL;
        constexpr std::uint64_t add_b = 0x33a213ec50ffe2e9ULL;
        constexpr std::uint64_t coef_a = 0xe7037ed1a0b428dbULL;
        constexpr std::uint64_t add_a = 0x8f3907f7b2b80c35ULL;
        constexpr int max_extra_padding = 0x02da;

        enum Label : std::uint32_t {
            label_padding = 0, label_bit_percent = 1, label_motif = 2, label_mix_offset = 3, label_salt = 3,
            label_profile_id = 5, label_generator = 6, label_pad_min = 7, label_pad_max = 8,
            label_pad_count = 9, label_pad_interval = 10, label_small_limit = 11, label_bit_min = 12,
            label_bit_max = 13, label_prefix_min = 14, label_prefix_max = 15, label_mix_mode = 16,
            label_mix_rounds = 17, label_mix_stride = 18, label_mix_offset_base = 19, label_mix_block = 20,
            label_chunk_policy = 21, label_chunk_initial = 22, label_chunk_first_cap = 22, label_chunk_max = 23,
            label_chunk_step = 24, label_chunk_jitter = 25, label_chunk_bucket = 26, label_idle_reset = 27,
            label_write_policy = 28, label_write_first = 29, label_write_bucket = 30, label_write_seq = 31,
            label_write_jitter = 32, label_record_prefix = 33, label_payload_pad = 34, label_write_target = 35,
            label_write_jitter_v = 36, label_write_next = 37, label_chunk_size = 38, label_chunk_jitter_v = 39,
        };

        constexpr std::uint32_t handshake_domain = 0x7053;
        constexpr std::uint32_t mix_handshake_domain = 0x51a7;
        constexpr std::uint32_t chunk_initial_domain = 0xf17c;

        constexpr std::uint64_t ns_seed_profile = 0xb46c2e7d9a1538f1ULL;
        constexpr std::uint64_t ns_seed_prefix = 0x5d9217c083e64ab9ULL;
        constexpr std::uint64_t ns_seed_motif = 0xa71f0c54d8396e2bULL;
        constexpr std::uint64_t ns_seed_salt = 0x3e8a91b52740f6cdULL;
        constexpr std::uint64_t ns_seed_mix = 0xc9f4260b7d1e835aULL;
        constexpr std::uint64_t ns_seed_chunk = 0x62d0b5e19c4a783fULL;
        constexpr std::uint64_t ns_seed_write = 0x917b3c48e6a205d4ULL;

        constexpr std::array<std::uint8_t, 24> profile_seed = {
            0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
            0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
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

        constexpr auto read_le64(std::span<std::uint8_t const> bytes, std::size_t off) noexcept -> std::uint64_t {
            std::uint64_t v = 0;
            for (std::size_t i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(bytes[off + i]) << (i * 8);
            return v;
        }

        constexpr auto derive_namespace(
            std::span<std::uint8_t const, 32> secret, std::uint32_t label, std::uint64_t seed_const) noexcept
            -> std::uint64_t {
            auto const s0 = read_le64(secret, 0), s1 = read_le64(secret, 8);
            auto const s2 = read_le64(secret, 16), s3 = read_le64(secret, 24);
            std::uint64_t const mixed = (static_cast<std::uint64_t>(label) * domain_mul)
                ^ (seed_const + namespace_add) ^ s0 ^ (s1 + golden_gamma) ^ std::rotl(s2, 17) ^ std::rotr(s3, 11);
            return splitmix64(mixed);
        }

        constexpr auto pick(std::uint32_t raw, int lo, int hi) noexcept -> int {
            return lo + static_cast<int>(static_cast<std::uint64_t>(raw) % (static_cast<std::uint64_t>(hi - lo) + 1ULL));
        }

        constexpr auto pick_u32(std::uint32_t raw, std::uint32_t lo, std::uint32_t hi) noexcept -> std::uint32_t {
            return lo + raw % (hi - lo + 1u);
        }
    }

    auto parse_mode(std::string_view name) noexcept -> std::expected<Mode, Error> {
        if (name.empty() || name == "default") return Mode::default_shaped;
        if (name == "unshaped") return Mode::unshaped;
        if (name == "unsafe-raw") return Mode::unsafe_raw;
        return std::unexpected(Error::invalid_request);
    }

    auto mode_name(Mode mode) noexcept -> std::string_view {
        switch (mode) {
            case Mode::default_shaped: return "default";
            case Mode::unshaped: return "unshaped";
            case Mode::unsafe_raw: return "unsafe-raw";
        }
        return "default";
    }

    auto valid_psk(View psk) noexcept -> bool {
        return psk.size() >= min_psk_len && psk.size() <= max_psk_len;
    }

    auto Profile::Namespaces::for_label(std::uint32_t label) const noexcept -> std::uint64_t {
        switch (label) {
            case label_padding: case label_bit_percent: case label_prefix_min:
            case label_prefix_max: case label_record_prefix: case label_payload_pad:
                return prefix;
            case label_motif:
                return motif;
            case label_mix_offset: case label_mix_mode: case label_mix_rounds:
            case label_mix_stride: case label_mix_offset_base: case label_mix_block:
                return mix;
            case label_chunk_policy: case label_chunk_initial: case label_chunk_max: case label_chunk_step:
            case label_chunk_jitter: case label_chunk_bucket: case label_chunk_size: case label_chunk_jitter_v:
                return chunk;
            case label_write_policy: case label_write_first: case label_write_bucket: case label_write_seq:
            case label_write_jitter: case label_write_target: case label_write_jitter_v: case label_write_next:
                return write;
            default:
                return profile;
        }
    }

    auto Profile::Namespaces::prf32(std::uint32_t label, std::uint32_t a, std::uint32_t b) const noexcept -> std::uint32_t {
        return prf32_fold(for_label(label), label, a, b);
    }

    auto Profile::Namespaces::prf_static(std::uint32_t label, std::uint32_t domain) const noexcept -> std::uint32_t {
        return prf32_fold(for_label(label), label, 0, domain);
    }

    auto Profile::Namespaces::prf_bytes(std::uint32_t label, std::uint32_t a, std::span<std::uint8_t> output) const noexcept -> void {
        std::uint64_t seed = for_label(label)
            ^ (static_cast<std::uint64_t>(a) * domain_mul + 0xb57de1f3f82cb33fULL)
            ^ (static_cast<std::uint64_t>(label) * 0xa24baed4963ee407ULL)
            ^ (static_cast<std::uint64_t>(output.size()) * 0x165667b19e3779f9ULL + 0x0d4cd3e7b14a36d7ULL);
        std::size_t offset = 0;
        while (offset < output.size()) {
            seed += golden_gamma;
            std::uint64_t const block = splitmix64(seed);
            for (unsigned shift = 0; shift < 64 && offset < output.size(); shift += 8) {
                output[offset++] = static_cast<std::uint8_t>(block >> shift);
            }
        }
    }

    auto Profile::derive(View psk) -> std::expected<Profile, Error> {
        if (!valid_psk(psk)) return std::unexpected(Error::invalid_length);
        std::array<std::uint8_t, 32> secret{};
        struct CleanseSecret { std::array<std::uint8_t, 32>& buf; ~CleanseSecret() { crypto::cleanse(buf); } } cleanse{secret};
        crypto::blake2b_256_parts(secret, profile_seed, psk);

        Profile prof;
        prof.ns_ = Namespaces{
            .profile = derive_namespace(secret, label_profile_id, ns_seed_profile),
            .prefix = derive_namespace(secret, label_padding, ns_seed_prefix),
            .motif = derive_namespace(secret, label_motif, ns_seed_motif),
            .salt = derive_namespace(secret, label_salt, ns_seed_salt),
            .mix = derive_namespace(secret, label_mix_mode, ns_seed_mix),
            .chunk = derive_namespace(secret, label_chunk_policy, ns_seed_chunk),
            .write = derive_namespace(secret, label_write_policy, ns_seed_write),
        };
        auto const& ns = prof.ns_;
        auto& p = prof.p_;

        p.pad_min = pick(ns.prf_static(label_pad_min, 0), 0x18, 0xa0);
        p.pad_max = std::min(p.pad_min + pick(ns.prf_static(label_pad_max, 0), 0xa0, 0x3c0), max_extra_padding);

        int prefix_min_hs = pick(ns.prf_static(label_prefix_min, handshake_domain), 0x10, 0x60);
        int const prefix_max_hs = std::min(prefix_min_hs + pick(ns.prf_static(label_prefix_max, handshake_domain), 0x10, 0xa0), 0x80);
        prefix_min_hs = std::min(prefix_min_hs, prefix_max_hs);
        int const salt_prefix_len = pick(ns.prf_static(label_record_prefix, handshake_domain), prefix_min_hs, prefix_max_hs);
        p.salt_block_len = static_cast<int>(salt_len) + salt_prefix_len;

        p.mix_rounds_handshake = pick_u32(ns.prf_static(label_mix_rounds, mix_handshake_domain), 1, 4);
        p.mix_stride_handshake = pick(ns.prf_static(label_mix_stride, mix_handshake_domain), 0x11, 0xfb);

        int prefix_min_rec = pick(ns.prf_static(label_prefix_min, 0), 0x08, 0x50);
        int const prefix_max_rec = std::min(prefix_min_rec + pick(ns.prf_static(label_prefix_max, 0), 0x10, 0xa0), 0x80);
        p.prefix_min_record = std::min(prefix_min_rec, prefix_max_rec);
        p.prefix_max_record = prefix_max_rec;

        p.chunk_initial = std::max(0x60, std::min(pick(ns.prf_static(label_chunk_initial, 0), 0x200, 0x05b4), 0x05b4));
        p.first_record_cap = std::max(0x100, std::min(pick(ns.prf_static(label_chunk_first_cap, chunk_initial_domain), 0x100, 0x300), std::min(p.chunk_initial, 0x300)));
        p.chunk_max = std::max(pick(ns.prf_static(label_chunk_max, 0), 0x2000, 0x3fff), p.chunk_initial);

        p.generator = ns.prf_static(label_generator, 0) & 3u;
        p.pad_count = pick_u32(ns.prf_static(label_pad_count, 0), 2, 8);
        p.pad_interval = pick_u32(ns.prf_static(label_pad_interval, 0), 2, 0x0b);
        p.small_limit = pick(ns.prf_static(label_small_limit, 0), 0x60, 0x300);
        p.bit_min = pick_u32(ns.prf_static(label_bit_min, 0), 0x18, 0x29);
        p.bit_max = pick_u32(ns.prf_static(label_bit_max, 0), 0x3a, 0x4c);
        p.mix_mode = ns.prf_static(label_mix_mode, 0) % 3u;
        p.mix_rounds = pick_u32(ns.prf_static(label_mix_rounds, 0), 1, 3);
        p.mix_stride = pick(ns.prf_static(label_mix_stride, 0), 2, 13);
        p.mix_offset_base = pick(ns.prf_static(label_mix_offset_base, 0), 0, 15);
        p.mix_block = pick(ns.prf_static(label_mix_block, 0), 8, 0x40);
        p.chunk_policy = ns.prf_static(label_chunk_policy, 0) % 3u;
        p.chunk_step = std::min(pick(ns.prf_static(label_chunk_step, 0), 0x400, 0x1000), 0x0b68);
        p.chunk_jitter = std::min(pick(ns.prf_static(label_chunk_jitter, 0), 0x10, 0xc0), 0x0b6);
        p.idle_reset_sec = pick(ns.prf_static(label_idle_reset, 0), 0x0c, 0x5a);
        p.write_policy = ns.prf_static(label_write_policy, 0) % 3u;
        p.write_first = pick_u32(ns.prf_static(label_write_first, 0), 4, 8);
        p.write_jitter = pick(ns.prf_static(label_write_jitter, 0), 0x08, 0x60);
        p.write_jitter_pct = pick(ns.prf_static(label_write_policy, 0x504c), 8, 0x30);
        p.g1 = pick(ns.prf_static(label_generator, 1), 0x18, 0x80);
        p.g2 = pick(ns.prf_static(label_generator, 2), 0x10, 0x60);
        p.g3 = pick(ns.prf_static(label_generator, 3), 0x10, 0x60);
        p.g4 = pick(ns.prf_static(label_generator, 4), 0x00, 0x09);
        p.g5 = pick(ns.prf_static(label_generator, 5), 0x01, 0x08);
        p.g6 = pick(ns.prf_static(label_generator, 6), 0x07, 0x17);
        p.record_prefix_max = p.prefix_max_record;
        p.pad_max_headroom = p.pad_max + max_extra_padding;

        for (std::uint32_t i = 0; i < 8; ++i) {
            p.chunk_buckets[i] = pick(ns.prf_static(label_chunk_bucket, i), 0x1000, p.chunk_max);
            p.write_buckets[i] = pick(ns.prf_static(label_write_bucket, i), 0x140, 0x05b4);
            p.write_seq[i] = pick(ns.prf_static(label_write_seq, i), 0x168, 0x05b4);
        }
        return prof;
    }

    auto Profile::record_prefix_len(std::uint32_t seq) const noexcept -> std::size_t {
        return static_cast<std::size_t>(pick(ns_.prf32(label_record_prefix, seq, 0), p_.prefix_min_record, p_.prefix_max_record));
    }

    auto Profile::chunk_payload_limit(std::uint32_t seq, int chunk_size) const noexcept -> int {
        if (chunk_size == 0) chunk_size = p_.chunk_initial;
        if (p_.chunk_policy == 1) {
            chunk_size = p_.chunk_buckets[ns_.prf32(label_chunk_size, seq, static_cast<std::uint32_t>(chunk_size)) % 8u];
        } else if (p_.chunk_policy == 2) {
            auto const raw = ns_.prf32(label_chunk_jitter_v, seq, static_cast<std::uint32_t>(chunk_size));
            chunk_size += static_cast<int>(raw % static_cast<std::uint32_t>(p_.chunk_jitter * 2 + 1)) - p_.chunk_jitter;
        }
        return std::max(0x40, std::min(chunk_size, p_.chunk_max));
    }

    auto Profile::next_chunk_size(int chunk_size) const noexcept -> int {
        if (chunk_size == 0) return p_.chunk_initial;
        return std::min(chunk_size + p_.chunk_step, p_.chunk_max);
    }

    auto Profile::write_target(std::uint32_t seq, int frame_len) const noexcept -> int {
        if (frame_len > 0x05b3) return frame_len <= 0xffff ? frame_len : 0xffff;
        int target_len = seq < p_.write_first
            ? p_.write_seq[seq]
            : p_.write_buckets[ns_.prf32(label_write_target, seq, static_cast<std::uint32_t>(frame_len)) % 8u];
        if (p_.write_policy == 2) {
            auto const raw = ns_.prf32(label_write_jitter_v, seq, 0);
            target_len = std::max(target_len + static_cast<int>(raw % static_cast<std::uint32_t>(p_.write_jitter * 2 + 1)) - p_.write_jitter, 1);
        }
        int const spread = std::min(
            max_extra_padding,
            static_cast<int>((static_cast<std::uint64_t>(frame_len) * static_cast<std::uint64_t>(p_.write_jitter_pct)) / 100ULL));
        if ((ns_.prf32(label_write_target, seq, static_cast<std::uint32_t>(spread)) & 1u) == 0u) {
            target_len = target_len + spread <= 0xffff ? target_len + spread : 0xffff;
        } else if (int const half = spread >> 1; target_len > half) {
            target_len -= half;
        }
        while (target_len >= 0 && frame_len > target_len) {
            int next_len = p_.write_buckets[ns_.prf32(label_write_next, seq, static_cast<std::uint32_t>(target_len)) % 8u];
            if (next_len <= target_len) {
                next_len = target_len + p_.pad_max;
                if (next_len > 0xffff) return 0xffff;
            }
            target_len = next_len;
        }
        return target_len;
    }

    auto Profile::first_record_padding_len(int padding_len, int prefix_len, int salt_prefix_len, int payload_len) const noexcept -> int {
        int const overhead_len = salt_prefix_len + prefix_len + padding_len;
        int const threshold_input = payload_len + (payload_len == 0 ? 0x27 : 0x37);
        int const threshold = std::max((threshold_input * 25 + 0x4a) / 75, 0xc0);
        if (overhead_len >= threshold) return padding_len;
        int target = std::min(threshold - salt_prefix_len - prefix_len, p_.pad_max + max_extra_padding);
        return target > 0xfffe ? padding_len : target;
    }

    auto Profile::padding_len(
        std::uint32_t seq, std::size_t payload_len, std::size_t prefix_len,
        std::size_t salt_prefix_len, std::size_t total_len) const noexcept -> std::size_t {
        int const pay = static_cast<int>(payload_len), pref = static_cast<int>(prefix_len);
        int const salt_pref = static_cast<int>(salt_prefix_len), total = static_cast<int>(total_len);
        int pad = 0;
        if (seq < p_.pad_count || (pay > 0 && pay <= p_.small_limit) || (p_.pad_interval > 0 && seq % p_.pad_interval == 0)) {
            pad = pick(ns_.prf32(label_payload_pad, seq, static_cast<std::uint32_t>(pay)), p_.pad_min, p_.pad_max);
        }
        int const frame_len = total + pref + static_cast<int>(header_cipher_len) + pad + pay + (pay > 0 ? static_cast<int>(tag_len) : 0);
        if (int const target_len = write_target(seq, frame_len); target_len > frame_len) {
            pad += std::min(target_len - frame_len, max_extra_padding);
        }
        if (total > 0) pad = first_record_padding_len(pad, pref, salt_pref, pay);
        return static_cast<std::size_t>(std::min(pad, 0xffff));
    }
}
