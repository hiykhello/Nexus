module;
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
module tls.certificate_trust;
import crypto.backend_errors;
import crypto;
import encoding.base64;
import std;

namespace tls {
    namespace {
        auto valid_rsa_public_key(EVP_PKEY const* key) -> bool {
            auto const* rsa = EVP_PKEY_get0_RSA(key);
            auto const* n = rsa ? RSA_get0_n(rsa) : nullptr;
            auto const* e = rsa ? RSA_get0_e(rsa) : nullptr;
            if (!n || !e) return false;
            auto n_bits = BN_num_bits(n);
            auto e_bits = BN_num_bits(e);
            if (n_bits < 2048 || n_bits > 8192 || e_bits < 17 || e_bits > 33) return false;
            if (!BN_is_odd(n) || !BN_is_odd(e)) return false;
            for (unsigned d = 3; d < 1000; d += 2) {
                bool prime = true;
                for (unsigned f = 3; f * f <= d; f += 2) {
                    if (d % f == 0) { prime = false; break; }
                }
                if (prime && BN_mod_word(n, d) == 0) return false;
            }
            std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> g(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> r(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> q(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> next(BN_new(), BN_free);
            if (!ctx || !g || !r || !q || !next) return false;
            if (BN_gcd(g.get(), n, e, ctx.get()) != 1 || !BN_is_one(g.get())) return false;
            int is_prime = 0;
            if (BN_primality_test(&is_prime, n, 16, ctx.get(), 0, nullptr) != 1 || is_prime != 0) return false;
            // Basic non-degeneracy check: reject perfect-square moduli (n = p^2).
            if (!BN_one(r.get()) || !BN_lshift(r.get(), r.get(), (n_bits + 1) / 2)) return false;
            for (int iter = 0; iter < 64; ++iter) {
                if (BN_div(q.get(), nullptr, n, r.get(), ctx.get()) != 1) return false;
                if (BN_add(next.get(), r.get(), q.get()) != 1 || !BN_rshift1(next.get(), next.get())) return false;
                if (BN_cmp(next.get(), r.get()) >= 0) break;
                if (!BN_copy(r.get(), next.get())) return false;
            }
            if (BN_sqr(q.get(), r.get(), ctx.get()) != 1) return false;
            return BN_cmp(q.get(), n) != 0;
        }

        auto valid_ed25519_public_key(EVP_PKEY const* key) -> bool {
            std::array<std::uint8_t, 32> raw{};
            std::size_t len = raw.size();
            if (EVP_PKEY_get_raw_public_key(key, raw.data(), &len) != 1 || len != raw.size()) return false;
            raw[31] &= 0x7fu;
            // Reject non-canonical y >= 2^255 - 19.
            if (raw[31] == 0x7fu && raw[0] >= 0xedu &&
                std::ranges::all_of(std::span(raw).subspan(1, 30), [](auto b) { return b == 0xffu; }))
                return false;
            // Reject all 8 Ed25519 small-order torsion points (orders 1, 2, 4, 8) and negative-zero encodings.
            static constexpr std::array<std::array<std::uint8_t, 32>, 5> kLowOrderY{{
                {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
                {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
                 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
                {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
                 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
            }};
            for (auto const& bad : kLowOrderY) {
                if (raw == bad) return false;
            }
            // Verify y decodes to an actual point on Ed25519: (u*v)^((p-1)/2) == 1 (mod p).
            static constexpr std::array<std::uint8_t, 32> kEdP{
                0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed};
            static constexpr std::array<std::uint8_t, 32> kEdD{
                0x52, 0x03, 0x6c, 0xee, 0x2b, 0x6f, 0xfe, 0x73, 0x8c, 0xc7, 0x40, 0x79, 0x77, 0x79, 0xe8, 0x98,
                0x00, 0x70, 0x0a, 0x4d, 0x41, 0x41, 0xd8, 0xab, 0x75, 0xeb, 0x4d, 0xca, 0x13, 0x59, 0x78, 0xa3};
            static constexpr std::array<std::uint8_t, 32> kEdExp{
                0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf6};
            std::array<std::uint8_t, 32> y_be{};
            for (std::size_t i = 0; i < 32; ++i) y_be[i] = raw[31 - i];
            std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> p(BN_bin2bn(kEdP.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> d(BN_bin2bn(kEdD.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> exp(BN_bin2bn(kEdExp.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> y(BN_bin2bn(y_be.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> y2(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> u(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> v(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> uv(BN_new(), BN_free);
            if (!ctx || !p || !d || !exp || !y || !y2 || !u || !v || !uv) return false;
            if (BN_mod_sqr(y2.get(), y.get(), p.get(), ctx.get()) != 1 ||
                BN_mod_sub(u.get(), y2.get(), BN_value_one(), p.get(), ctx.get()) != 1 ||
                BN_mod_mul(v.get(), d.get(), y2.get(), p.get(), ctx.get()) != 1 ||
                BN_mod_add(v.get(), v.get(), BN_value_one(), p.get(), ctx.get()) != 1 ||
                BN_mod_mul(uv.get(), u.get(), v.get(), p.get(), ctx.get()) != 1 ||
                BN_mod_exp(uv.get(), uv.get(), exp.get(), p.get(), ctx.get()) != 1)
                return false;
            return BN_is_one(uv.get()) == 1;
        }

        auto valid_mldsa_public_key(EVP_PKEY const* key, std::size_t expected_len) -> bool {
            std::size_t len = 0;
            if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1 || len != expected_len || len <= 32)
                return false;
            std::vector<std::uint8_t> raw(len);
            if (EVP_PKEY_get_raw_public_key(key, raw.data(), &len) != 1 || len != expected_len)
                return false;
            // FIPS 204 public key = rho (32 bytes) || t1 (k * 320 bytes of 10-bit coefficients).
            // Reject degenerate t1 polynomials whose centered scaled values t1*2^13 mod q stay small
            // (including all-zero and all-1023 encodings): require at least one coeff in [64, 959].
            auto t1 = std::span<std::uint8_t const>(raw).subspan(32);
            if (t1.empty() || t1.size() % 320 != 0) return false;
            for (std::size_t off = 0; off < t1.size(); off += 320) {
                auto poly = t1.subspan(off, 320);
                bool has_mid = false;
                for (std::size_t j = 0; j < 320; j += 5) {
                    std::uint16_t c0 = static_cast<std::uint16_t>((poly[j] | (unsigned(poly[j + 1]) << 8)) & 0x3ffu);
                    std::uint16_t c1 = static_cast<std::uint16_t>(((poly[j + 1] >> 2) | (unsigned(poly[j + 2]) << 6)) & 0x3ffu);
                    std::uint16_t c2 = static_cast<std::uint16_t>(((poly[j + 2] >> 4) | (unsigned(poly[j + 3]) << 4)) & 0x3ffu);
                    std::uint16_t c3 = static_cast<std::uint16_t>(((poly[j + 3] >> 6) | (unsigned(poly[j + 4]) << 2)) & 0x3ffu);
                    if ((c0 >= 64 && c0 <= 959) || (c1 >= 64 && c1 <= 959) ||
                        (c2 >= 64 && c2 <= 959) || (c3 >= 64 && c3 <= 959)) {
                        has_mid = true;
                        break;
                    }
                }
                if (!has_mid) return false;
            }
            return true;
        }

        auto spki_key_signature_scheme(EVP_PKEY const* key) -> std::optional<std::uint16_t> {
            if (!key) return std::nullopt;
            switch (EVP_PKEY_id(key)) {
            case EVP_PKEY_RSA:
                return valid_rsa_public_key(key) ? std::optional<std::uint16_t>{0x0804} : std::nullopt;
            case EVP_PKEY_EC: {
                auto const* ec = EVP_PKEY_get0_EC_KEY(key);
                auto const* group = ec ? EC_KEY_get0_group(ec) : nullptr;
                auto const* point = ec ? EC_KEY_get0_public_key(ec) : nullptr;
                if (!group || !point) return std::nullopt;
                if (EC_POINT_is_at_infinity(group, point) || EC_POINT_is_on_curve(group, point, nullptr) != 1)
                    return std::nullopt;
                switch (EC_GROUP_get_curve_name(group)) {
                case NID_X9_62_prime256v1: return std::uint16_t{0x0403};
                case NID_secp384r1: return std::uint16_t{0x0503};
                case NID_secp521r1: return std::uint16_t{0x0603};
                default: return std::nullopt;
                }
            }
            case EVP_PKEY_ED25519:
                return valid_ed25519_public_key(key) ? std::optional<std::uint16_t>{0x0807} : std::nullopt;
            case EVP_PKEY_ML_DSA_44:
                return valid_mldsa_public_key(key, 1312) ? std::optional<std::uint16_t>{0x0904} : std::nullopt;
            case EVP_PKEY_ML_DSA_65:
                return valid_mldsa_public_key(key, 1952) ? std::optional<std::uint16_t>{0x0905} : std::nullopt;
            case EVP_PKEY_ML_DSA_87:
                return valid_mldsa_public_key(key, 2592) ? std::optional<std::uint16_t>{0x0906} : std::nullopt;
            default:
                return std::nullopt;
            }
        }

        auto extract_raw_leaf_spki_der(std::span<std::uint8_t const> certificate_der, bool decode_pubkey)
            -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
            constexpr std::size_t max_cert = 1048576;
            if (certificate_der.empty() || certificate_der.size() > max_cert)
                return std::unexpected(CertificateTrustError::invalid_input);
            crypto::BackendErrors backend_errors;
            auto const* cursor = certificate_der.data();
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                d2i_X509(nullptr, &cursor, static_cast<long>(certificate_der.size())), X509_free);
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
            if (!cert || cursor != certificate_der.data() + certificate_der.size())
                return std::unexpected(CertificateTrustError::invalid_certificate);
            auto* spki = X509_get_X509_PUBKEY(cert.get());
            if (!spki) return std::unexpected(CertificateTrustError::invalid_certificate);
            std::uint8_t* bytes = nullptr;
            auto size = i2d_X509_PUBKEY(spki, &bytes);
            std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> memory(bytes, OPENSSL_free);
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
            if (size <= 0 || !bytes) return std::unexpected(CertificateTrustError::invalid_certificate);
            if (decode_pubkey) {
                CBS pub_cbs;
                CBS_init(&pub_cbs, bytes, static_cast<std::size_t>(size));
                std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
                    EVP_parse_public_key(&pub_cbs), EVP_PKEY_free);
                if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
                if (!key || CBS_len(&pub_cbs) != 0)
                    return std::unexpected(CertificateTrustError::invalid_certificate);
            }
            return std::vector<std::uint8_t>(bytes, bytes + static_cast<std::size_t>(size));
        }
    }

    auto PinnedSpki::from_der(std::span<std::uint8_t const> spki_der)
        -> std::expected<PinnedSpki, CertificateTrustError> {
        auto scheme = spki_required_signature_scheme(spki_der);
        if (!scheme) return std::unexpected(scheme.error());
        return PinnedSpki(std::vector<std::uint8_t>(spki_der.begin(), spki_der.end()), *scheme);
    }

    auto PinnedSpki::parse(std::string_view input)
        -> std::expected<PinnedSpki, CertificateTrustError> {
        auto der = parse_spki_public_key_der(input);
        if (!der) return std::unexpected(der.error());
        return from_der(*der);
    }

    auto spki_required_signature_scheme(std::span<std::uint8_t const> spki_der)
        -> std::expected<std::uint16_t, CertificateTrustError> {
        constexpr std::size_t max_spki_bytes = 16384;
        if (spki_der.empty() || spki_der.size() > max_spki_bytes)
            return std::unexpected(CertificateTrustError::invalid_input);
        crypto::BackendErrors backend_errors;
        CBS spki_cbs;
        CBS_init(&spki_cbs, spki_der.data(), spki_der.size());
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
            EVP_parse_public_key(&spki_cbs), EVP_PKEY_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
        if (!key || CBS_len(&spki_cbs) != 0)
            return std::unexpected(CertificateTrustError::invalid_input);
        auto scheme = spki_key_signature_scheme(key.get());
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
        if (!scheme) return std::unexpected(CertificateTrustError::invalid_input);
        bssl::ScopedCBB cbb;
        std::array<std::uint8_t, 4096> stack_buf{};
        if (spki_der.size() <= stack_buf.size()) {
            if (!CBB_init_fixed(cbb.get(), stack_buf.data(), spki_der.size()))
                return std::unexpected(CertificateTrustError::crypto_error);
            bool const marshaled = EVP_marshal_public_key(cbb.get(), key.get()) && CBB_flush(cbb.get());
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
            if (!marshaled || CBB_len(cbb.get()) != spki_der.size() ||
                !crypto::constant_time_equal({stack_buf.data(), CBB_len(cbb.get())}, spki_der))
                return std::unexpected(CertificateTrustError::invalid_input);
            return *scheme;
        }
        if (!CBB_init(cbb.get(), spki_der.size()))
            return std::unexpected(CertificateTrustError::crypto_error);
        std::uint8_t* reencoded = nullptr;
        std::size_t reencoded_len = 0;
        bool const marshaled = EVP_marshal_public_key(cbb.get(), key.get()) && CBB_finish(cbb.get(), &reencoded, &reencoded_len);
        std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> reencoded_guard(reencoded, OPENSSL_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
        if (!marshaled || reencoded_len == 0 || !reencoded)
            return std::unexpected(CertificateTrustError::invalid_input);
        auto canonical = std::span<std::uint8_t const>(reencoded, reencoded_len);
        if (!crypto::constant_time_equal(canonical, spki_der))
            return std::unexpected(CertificateTrustError::invalid_input);
        return *scheme;
    }

    auto validate_spki_public_key_der(std::span<std::uint8_t const> spki_der)
        -> std::expected<void, CertificateTrustError> {
        auto scheme = spki_required_signature_scheme(spki_der);
        if (!scheme) return std::unexpected(scheme.error());
        return {};
    }

    auto parse_spki_public_key_der(std::string_view input)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
        constexpr std::size_t max_spki_bytes = 16384;
        constexpr std::string_view begin = "-----BEGIN PUBLIC KEY-----";
        constexpr std::string_view end = "-----END PUBLIC KEY-----";
        if (input.empty() || input.size() > max_spki_bytes || input.find('\0') != std::string_view::npos)
            return std::unexpected(CertificateTrustError::invalid_input);
        auto is_ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!input.empty() && is_ws(input.front())) input.remove_prefix(1);
        while (!input.empty() && is_ws(input.back())) input.remove_suffix(1);
        if (input.empty()) return std::unexpected(CertificateTrustError::invalid_input);
        std::vector<std::uint8_t> der;
        if (input.find("-----") != std::string_view::npos) {
            if (!input.starts_with(begin))
                return std::unexpected(CertificateTrustError::invalid_input);
            auto end_pos = input.find(end, begin.size());
            if (end_pos == std::string_view::npos || end_pos + end.size() != input.size())
                return std::unexpected(CertificateTrustError::invalid_input);
            auto body = input.substr(begin.size(), end_pos - begin.size());
            while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) body.remove_prefix(1);
            if (body.empty() || (body.front() != '\n' && body.front() != '\r') ||
                (body.back() != '\n' && body.back() != '\r'))
                return std::unexpected(CertificateTrustError::invalid_input);
            std::string compact;
            compact.reserve(body.size());
            for (char c : body) {
                if (!is_ws(c)) compact.push_back(c);
            }
            if (!encoding::decode_base64_strict(compact, der))
                return std::unexpected(CertificateTrustError::invalid_input);
        } else {
            if (!encoding::decode_base64_strict(input, der))
                return std::unexpected(CertificateTrustError::invalid_input);
        }
        if (auto ok = validate_spki_public_key_der(der); !ok)
            return std::unexpected(ok.error());
        return der;
    }

    auto extract_certificate_spki_der(std::span<std::uint8_t const> certificate_der)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
        return extract_raw_leaf_spki_der(certificate_der, true);
    }

    auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        PinnedSpki const& expected_spki)
        -> std::expected<void, CertificateTrustError> {
        constexpr std::size_t max_cert = 1048576, max_total = 4194304;
        if (chain.empty() || chain.size() > 16 || expected_spki.der().empty())
            return std::unexpected(CertificateTrustError::invalid_input);
        std::size_t total = 0;
        for (auto der : chain) {
            if (der.empty() || der.size() > max_cert || der.size() > max_total - total)
                return std::unexpected(CertificateTrustError::invalid_input);
            total += der.size();
        }
        auto leaf_spki = extract_raw_leaf_spki_der(chain[0], false);
        if (!leaf_spki) return std::unexpected(leaf_spki.error());
        if (!crypto::constant_time_equal(*leaf_spki, expected_spki.der()))
            return std::unexpected(CertificateTrustError::verification_failed);
        return {};
    }

    auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::uint8_t const> expected_spki_der)
        -> std::expected<void, CertificateTrustError> {
        auto pinned = PinnedSpki::from_der(expected_spki_der);
        if (!pinned) return std::unexpected(pinned.error());
        return verify_server_certificate_spki(chain, *pinned);
    }
}
