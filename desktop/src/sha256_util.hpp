// Self-contained FIPS 180-4 SHA-256 and Workspace v2 collision-free tag helpers.
// Matches Core src/provider/workspace_detail.cppm make_collision_free_tag byte-for-byte.
#pragma once

namespace desktop::ws_hash {
    inline auto sha256_bytes(std::string_view input) -> std::array<std::uint8_t, 32> {
        static constexpr std::uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffaU, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        std::uint32_t h[8] = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
        };
        std::vector<std::uint8_t> msg(input.begin(), input.end());
        std::uint64_t const bit_len = static_cast<std::uint64_t>(msg.size()) * 8ULL;
        msg.push_back(0x80u);
        while ((msg.size() % 64u) != 56u) msg.push_back(0x00u);
        for (int s = 56; s >= 0; s -= 8) msg.push_back(static_cast<std::uint8_t>((bit_len >> s) & 0xffu));

        auto ror = [](std::uint32_t v, unsigned n) noexcept -> std::uint32_t { return (v >> n) | (v << (32u - n)); };
        for (std::size_t off = 0; off < msg.size(); off += 64u) {
            std::uint32_t w[64]{};
            for (std::size_t i = 0; i < 16; ++i) {
                std::size_t p = off + i * 4u;
                w[i] = (std::uint32_t{msg[p]} << 24) | (std::uint32_t{msg[p + 1]} << 16) |
                       (std::uint32_t{msg[p + 2]} << 8) | std::uint32_t{msg[p + 3]};
            }
            for (std::size_t i = 16; i < 64; ++i) {
                std::uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
                std::uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (std::size_t i = 0; i < 64; ++i) {
                std::uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
                std::uint32_t ch = (e & f) ^ ((~e) & g);
                std::uint32_t temp1 = hh + S1 + ch + kK[i] + w[i];
                std::uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
                std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                std::uint32_t temp2 = S0 + maj;
                hh = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<std::uint8_t>((h[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<std::uint8_t>((h[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<std::uint8_t>((h[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<std::uint8_t>(h[i] & 0xffu);
        }
        return out;
    }

    inline auto sha256_hex(std::string_view input) -> std::string {
        static constexpr char kHex[] = "0123456789abcdef";
        auto bytes = sha256_bytes(input);
        std::string out;
        out.reserve(64);
        for (auto b : bytes) {
            out.push_back(kHex[(b >> 4) & 0xfu]);
            out.push_back(kHex[b & 0xfu]);
        }
        return out;
    }

    inline auto lower_ascii(std::string_view sv) -> std::string {
        std::string out;
        out.reserve(sv.size());
        for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
        return out;
    }

    inline auto trim_ascii(std::string_view sv) -> std::string_view {
        while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n'))
            sv.remove_prefix(1);
        while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n'))
            sv.remove_suffix(1);
        return sv;
    }

    inline auto is_clean_tag(std::string_view tag) noexcept -> bool {
        if (tag.empty() || tag.size() > 64u) return false;
        for (unsigned char c : tag) {
            if (!(std::isalnum(c) || c == '-' || c == '_')) return false;
        }
        return true;
    }

    // Collision-free immutable tag: "<prefix>" + slug(id, 44) + "_" + sha256(id)[:8]
    inline auto make_collision_free_tag(std::string_view prefix, std::string_view id) -> std::string {
        std::string slug;
        slug.reserve(std::min<std::size_t>(id.size(), 44u));
        for (unsigned char c : id) {
            if (slug.size() >= 44u) break;
            if (std::isalnum(c) || c == '-' || c == '_') slug.push_back(static_cast<char>(c));
            else if ((c == ' ' || c == '.' || c == '+' || c == '/') && !slug.empty() && slug.back() != '-') slug.push_back('-');
        }
        while (!slug.empty() && slug.front() == '-') slug.erase(slug.begin());
        while (!slug.empty() && slug.back() == '-') slug.pop_back();
        if (slug.empty()) slug = "item";
        return std::string(prefix) + slug + "_" + sha256_hex(id).substr(0, 8u);
    }

    inline auto normalize_target_ref(std::string_view raw) -> std::string {
        auto t = trim_ascii(raw);
        auto l = lower_ascii(t);
        if (l == "direct") return "direct";
        if (l == "block" || l == "reject") return "block";
        if (l == "proxy") return "grp_proxy";
        return std::string(t);
    }
}
