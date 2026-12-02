#pragma once
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

import std;
import crypto;

namespace mtls_test {
    template<class T, auto Free>
    struct SslPtr {
        T* p = nullptr;
        SslPtr() noexcept = default;
        explicit SslPtr(T* ptr) noexcept : p(ptr) {}
        ~SslPtr() { if (p) Free(p); }
        SslPtr(SslPtr const&) = delete;
        auto operator=(SslPtr const&) -> SslPtr& = delete;
        SslPtr(SslPtr&& o) noexcept : p(std::exchange(o.p, nullptr)) {}
        auto operator=(SslPtr&& o) noexcept -> SslPtr& {
            if (this != &o) { if (p) Free(p); p = std::exchange(o.p, nullptr); }
            return *this;
        }
        auto get() const noexcept -> T* { return p; }
        explicit operator bool() const noexcept { return p != nullptr; }
    };

    enum class KeyKind { ecdsa_p256, ecdsa_p384, ed25519, rsa_2048 };

    struct TestCert {
        std::string cert_pem;
        std::string key_pem;
        crypto::Bytes cert_der;
        crypto::Bytes key_der;
        SslPtr<X509, X509_free> x509;
        SslPtr<EVP_PKEY, EVP_PKEY_free> pkey;
        std::int64_t valid_time = 0;
    };

    inline auto bio_to_string(BIO* b) -> std::string {
        BUF_MEM* mem = nullptr;
        BIO_get_mem_ptr(b, &mem);
        return (mem && mem->data && mem->length) ? std::string(mem->data, mem->length) : std::string{};
    }

    inline auto generate_key(KeyKind kind) -> SslPtr<EVP_PKEY, EVP_PKEY_free> {
        if (kind == KeyKind::ed25519) {
            SslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
            if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) return {};
            EVP_PKEY* raw = nullptr;
            if (EVP_PKEY_keygen(ctx.get(), &raw) != 1 || !raw) return {};
            return SslPtr<EVP_PKEY, EVP_PKEY_free>(raw);
        }
        if (kind == KeyKind::rsa_2048) {
            SslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
            if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
                EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) != 1) return {};
            EVP_PKEY* raw = nullptr;
            if (EVP_PKEY_keygen(ctx.get(), &raw) != 1 || !raw) return {};
            return SslPtr<EVP_PKEY, EVP_PKEY_free>(raw);
        }
        int const nid = kind == KeyKind::ecdsa_p384 ? NID_secp384r1 : NID_X9_62_prime256v1;
        SslPtr<EC_KEY, EC_KEY_free> ec(EC_KEY_new_by_curve_name(nid));
        if (!ec || EC_KEY_generate_key(ec.get()) != 1) return {};
        SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(EVP_PKEY_new());
        if (!pkey || EVP_PKEY_set1_EC_KEY(pkey.get(), ec.get()) != 1) return {};
        return pkey;
    }

    inline auto sign_x509(X509* cert, EVP_PKEY* issuer_key) -> bool {
        EVP_MD const* md = EVP_PKEY_id(issuer_key) == EVP_PKEY_ED25519 ? nullptr : EVP_sha256();
        return X509_sign(cert, issuer_key, md) > 0;
    }

    inline auto finalize_cert(SslPtr<X509, X509_free> x, SslPtr<EVP_PKEY, EVP_PKEY_free> pkey) -> TestCert {
        TestCert out;
        SslPtr<BIO, BIO_free> cb(BIO_new(BIO_s_mem())), kb(BIO_new(BIO_s_mem()));
        PEM_write_bio_X509(cb.get(), x.get());
        PEM_write_bio_PrivateKey(kb.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);
        out.cert_pem = bio_to_string(cb.get());
        out.key_pem = bio_to_string(kb.get());
        int const dlen = i2d_X509(x.get(), nullptr);
        out.cert_der.resize(static_cast<std::size_t>(dlen));
        unsigned char* p = out.cert_der.data();
        i2d_X509(x.get(), &p);
        SslPtr<PKCS8_PRIV_KEY_INFO, PKCS8_PRIV_KEY_INFO_free> p8(EVP_PKEY2PKCS8(pkey.get()));
        int const klen = i2d_PKCS8_PRIV_KEY_INFO(p8.get(), nullptr);
        out.key_der.resize(static_cast<std::size_t>(klen));
        unsigned char* kp = out.key_der.data();
        i2d_PKCS8_PRIV_KEY_INFO(p8.get(), &kp);
        out.x509 = std::move(x);
        out.pkey = std::move(pkey);
        out.valid_time = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        return out;
    }

    inline auto add_ext(X509* x, X509* issuer, int nid, std::string val) -> bool {
        X509V3_CTX ctx{};
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer ? issuer : x, x, nullptr, nullptr, 0);
        SslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(X509V3_EXT_nconf_nid(nullptr, &ctx, nid, val.data()));
        return ext && X509_add_ext(x, ext.get(), -1) == 1;
    }

    inline auto next_serial() -> long {
        static std::atomic<long> s{100};
        return s.fetch_add(1);
    }

    inline auto make_ca(std::string_view cn, KeyKind kind = KeyKind::ecdsa_p256) -> TestCert {
        auto pkey = generate_key(kind);
        SslPtr<X509, X509_free> x(X509_new());
        X509_set_version(x.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x.get()), next_serial());
        X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(x.get()), 86400 * 30);
        X509_set_pubkey(x.get(), pkey.get());
        auto* sub = X509_get_subject_name(x.get());
        X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(cn.data()), static_cast<int>(cn.size()), -1, 0);
        X509_set_issuer_name(x.get(), sub);
        add_ext(x.get(), x.get(), NID_basic_constraints, "critical,CA:TRUE");
        add_ext(x.get(), x.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
        add_ext(x.get(), x.get(), NID_subject_key_identifier, "hash");
        sign_x509(x.get(), pkey.get());
        return finalize_cert(std::move(x), std::move(pkey));
    }

    inline auto make_intermediate_ca(std::string_view cn, TestCert const& issuer, KeyKind kind = KeyKind::ecdsa_p256) -> TestCert {
        auto pkey = generate_key(kind);
        SslPtr<X509, X509_free> x(X509_new());
        X509_set_version(x.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x.get()), next_serial());
        X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(x.get()), 86400 * 30);
        X509_set_pubkey(x.get(), pkey.get());
        auto* sub = X509_get_subject_name(x.get());
        X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(cn.data()), static_cast<int>(cn.size()), -1, 0);
        X509_set_issuer_name(x.get(), X509_get_subject_name(issuer.x509.get()));
        add_ext(x.get(), issuer.x509.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
        add_ext(x.get(), issuer.x509.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
        add_ext(x.get(), issuer.x509.get(), NID_subject_key_identifier, "hash");
        sign_x509(x.get(), issuer.pkey.get());
        return finalize_cert(std::move(x), std::move(pkey));
    }

    inline auto make_leaf(std::string_view cn, std::string_view san_ext, bool is_server,
        KeyKind kind, TestCert const& issuer) -> TestCert {
        auto pkey = generate_key(kind);
        SslPtr<X509, X509_free> x(X509_new());
        X509_set_version(x.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x.get()), next_serial());
        X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(x.get()), 86400 * 30);
        X509_set_pubkey(x.get(), pkey.get());
        auto* sub = X509_get_subject_name(x.get());
        X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(cn.data()), static_cast<int>(cn.size()), -1, 0);
        X509_set_issuer_name(x.get(), X509_get_subject_name(issuer.x509.get()));
        add_ext(x.get(), issuer.x509.get(), NID_basic_constraints, "critical,CA:FALSE");
        add_ext(x.get(), issuer.x509.get(), NID_key_usage, "critical,digitalSignature");
        add_ext(x.get(), issuer.x509.get(), NID_ext_key_usage, is_server ? "serverAuth" : "clientAuth");
        if (!san_ext.empty()) add_ext(x.get(), issuer.x509.get(), NID_subject_alt_name, std::string(san_ext));
        sign_x509(x.get(), issuer.pkey.get());
        return finalize_cert(std::move(x), std::move(pkey));
    }
}
