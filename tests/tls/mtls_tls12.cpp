#include "mtls_test_pki.hpp"

import std;
import crypto;
import crypto.ecdh;
import tls.certificate_trust;
import tls.client_credential;
import tls.handshake;
import tls.hello;
import tls.mtls;
import tls.profiles;
import tls.record;
import tls.record_stream;
import tls.tls12_client;
import tls.tls12_peer_auth;
import tls.tls12_schedule;
import tls.transcript;

namespace t = tls;
namespace c = ::crypto;
using mtls_test::KeyKind;
using mtls_test::TestCert;

namespace {
    auto u16(std::span<std::uint8_t const> b, std::size_t p) -> std::uint16_t {
        return static_cast<std::uint16_t>((std::uint16_t{b[p]} << 8) | b[p + 1]);
    }
    auto u24(std::span<std::uint8_t const> b, std::size_t p) -> std::size_t {
        return (std::size_t{b[p]} << 16) | (std::size_t{b[p + 1]} << 8) | b[p + 2];
    }
    auto put16(c::Bytes& out, std::size_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v));
    }
    auto put24(c::Bytes& out, std::size_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 16));
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v));
    }
    auto plain_record(std::uint8_t type, std::span<std::uint8_t const> body) -> c::Bytes {
        c::Bytes out{type, 3, 3, static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    auto sign_tls12_ske(EVP_PKEY* key, std::uint16_t scheme, std::span<std::uint8_t const> input) -> c::Bytes {
        mtls_test::SslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new());
        EVP_PKEY_CTX* pctx = nullptr;
        EVP_MD const* md = (scheme == 0x0503 || scheme == 0x0805) ? EVP_sha384() : EVP_sha256();
        EVP_DigestSignInit(ctx.get(), &pctx, md, nullptr, key);
        std::size_t len = 0;
        EVP_DigestSign(ctx.get(), nullptr, &len, input.data(), input.size());
        c::Bytes sig(len);
        EVP_DigestSign(ctx.get(), sig.data(), &len, input.data(), input.size());
        sig.resize(len);
        return sig;
    }

    struct Tls12Outcome {
        bool ok = false;
        bool client_cert_present = false;
        bool client_cv_present = false;
        std::size_t client_chain_len = 0;
        std::uint16_t cv_scheme = 0;
        c::Bytes client_leaf_der;
        c::Bytes raw_cv_wire;
        c::Bytes transcript_before_cv;
    };

    auto run_tls12_mtls_handshake(
        t::Tls12Client& client,
        TestCert const& server_leaf,
        TestCert const& client_ca,
        std::uint16_t cipher_suite,
        std::vector<std::uint8_t> const& cert_types,
        std::vector<std::uint16_t> const& offered_schemes,
        bool send_cert_request = true) -> Tls12Outcome {
        Tls12Outcome out;
        auto const hash = (cipher_suite == 0xc02c || cipher_suite == 0xc030) ? c::Hash::sha384 : c::Hash::sha256;
        auto const aead = (cipher_suite == 0xc02c || cipher_suite == 0xc030) ? c::Aead::aes_256_gcm : c::Aead::aes_128_gcm;
        std::size_t const key_size = aead == c::Aead::aes_128_gcm ? 16 : 32;

        // 1. Read ClientHello
        auto ch_rec = client.initial_record();
        if (!ch_rec || ch_rec->size() < 9 || (*ch_rec)[0] != 22) return out;
        auto ch_wire = std::span<std::uint8_t const>(*ch_rec).subspan(5);
        auto ch = t::ClientHello::parse(ch_wire.subspan(4));
        if (!ch) return out;

        auto transcript = t::Transcript::create(hash);
        if (!transcript || !transcript->append(ch_wire)) return out;
        c::Bytes raw_transcript(ch_wire.begin(), ch_wire.end());

        auto append_hs = [&](c::Bytes const& wire) -> bool {
            if (!transcript->append(wire)) return false;
            raw_transcript.insert(raw_transcript.end(), wire.begin(), wire.end());
            return true;
        };

        // 2. Build ServerHello (TLS 1.2 + EMS + renegotiation_info)
        std::array<std::uint8_t, 32> server_random{};
        if (!c::random_bytes(server_random)) return out;
        c::Bytes sh_body{3, 3};
        sh_body.insert(sh_body.end(), server_random.begin(), server_random.end());
        sh_body.push_back(0); // session_id len
        put16(sh_body, cipher_suite);
        sh_body.push_back(0); // compression
        // extensions: EMS (23, empty), renegotiation_info (0xff01, {0})
        c::Bytes sh_exts;
        put16(sh_exts, 23); put16(sh_exts, 0);
        put16(sh_exts, 0xff01); put16(sh_exts, 1); sh_exts.push_back(0);
        put16(sh_body, sh_exts.size());
        sh_body.insert(sh_body.end(), sh_exts.begin(), sh_exts.end());
        auto sh_wire = t::HandshakeDecoder::encode(2, sh_body);
        if (!sh_wire || !append_hs(*sh_wire)) return out;

        // 3. Server Certificate
        c::Bytes sc_body;
        put24(sc_body, 3 + server_leaf.cert_der.size());
        put24(sc_body, server_leaf.cert_der.size());
        sc_body.insert(sc_body.end(), server_leaf.cert_der.begin(), server_leaf.cert_der.end());
        auto sc_wire = t::HandshakeDecoder::encode(11, sc_body);
        if (!sc_wire || !append_hs(*sc_wire)) return out;

        // 4. ServerKeyExchange (X25519)
        auto srv_x25519 = c::X25519Private::generate();
        auto srv_pub = srv_x25519->public_key();
        if (!srv_x25519 || !srv_pub) return out;
        c::Bytes params{3, 0, 29, 32};
        params.insert(params.end(), srv_pub->begin(), srv_pub->end());
        c::Bytes ske_signed;
        ske_signed.insert(ske_signed.end(), ch->random.begin(), ch->random.end());
        ske_signed.insert(ske_signed.end(), server_random.begin(), server_random.end());
        ske_signed.insert(ske_signed.end(), params.begin(), params.end());
        std::uint16_t const ske_scheme = 0x0403;
        auto ske_sig = sign_tls12_ske(server_leaf.pkey.get(), ske_scheme, ske_signed);
        c::Bytes ske_body = params;
        put16(ske_body, ske_scheme);
        put16(ske_body, ske_sig.size());
        ske_body.insert(ske_body.end(), ske_sig.begin(), ske_sig.end());
        auto ske_wire = t::HandshakeDecoder::encode(12, ske_body);
        if (!ske_wire || !append_hs(*ske_wire)) return out;

        // 5. Optional CertificateRequest
        c::Bytes server_flight;
        server_flight.append_range(plain_record(22, *sh_wire));
        server_flight.append_range(plain_record(22, *sc_wire));
        server_flight.append_range(plain_record(22, *ske_wire));
        if (send_cert_request) {
            auto cr_wire = t::encode_tls12_certificate_request(cert_types, offered_schemes);
            if (!cr_wire || !append_hs(*cr_wire)) return out;
            server_flight.append_range(plain_record(22, *cr_wire));
        }

        // 6. ServerHelloDone
        auto shd_wire = t::HandshakeDecoder::encode(14, {});
        if (!shd_wire || !append_hs(*shd_wire)) return out;
        server_flight.append_range(plain_record(22, *shd_wire));

        // Feed server flight to client (record by record)
        c::Bytes client_outbound;
        for (std::size_t pos = 0; pos < server_flight.size();) {
            auto res = client.feed(std::span<std::uint8_t const>(server_flight).subspan(pos));
            if (!res || !res->consumed) return out;
            pos += res->consumed;
            if (!res->outbound.empty()) client_outbound = std::move(res->outbound);
        }
        if (client_outbound.empty()) return out;

        // 7. Parse client's plaintext handshake records, CCS, and encrypted Finished
        t::RecordStream rs;
        auto hs_dec = t::HandshakeDecoder::create(4194300);
        if (!hs_dec) return out;
        bool ccs_seen = false;
        c::Bytes enc_client_fin;
        std::vector<t::HandshakeMessage> client_msgs;
        for (std::size_t pos = 0; pos < client_outbound.size();) {
            auto framing = ccs_seen ? t::RecordFraming::tls12_gcm : t::RecordFraming::plaintext;
            auto framed = rs.feed(std::span<std::uint8_t const>(client_outbound).subspan(pos), framing);
            if (!framed || !framed->consumed) return out;
            pos += framed->consumed;
            if (!framed->record) continue;
            auto const& rec = framed->record->bytes;
            if (!ccs_seen && rec[0] == 22) {
                auto msgs = hs_dec->feed(std::span(rec).subspan(5));
                if (!msgs) return out;
                for (auto& m : *msgs) client_msgs.push_back(std::move(m));
            } else if (!ccs_seen && rec[0] == 20) {
                if (rec.size() != 6 || rec[5] != 1) return out;
                ccs_seen = true;
            } else if (ccs_seen && rec[0] == 22) {
                enc_client_fin = rec;
            } else return out;
        }
        if (!ccs_seen || enc_client_fin.empty() || hs_dec->pending_bytes() != 0) return out;

        // Validate client handshake message order!
        std::size_t idx = 0;
        std::vector<c::Bytes> client_chain;
        if (send_cert_request) {
            if (idx >= client_msgs.size() || client_msgs[idx].type != 11) return out;
            auto const& body = client_msgs[idx].body;
            if (body.size() < 3 || u24(body, 0) != body.size() - 3) return out;
            auto wire = t::HandshakeDecoder::encode(11, body, 4194300);
            if (!wire || !append_hs(*wire)) return out;
            for (std::size_t p = 3; p < body.size();) {
                if (body.size() - p < 3) return out;
                auto clen = u24(body, p); p += 3;
                if (!clen || clen > body.size() - p) return out;
                client_chain.emplace_back(body.begin() + static_cast<std::ptrdiff_t>(p),
                    body.begin() + static_cast<std::ptrdiff_t>(p + clen));
                p += clen;
            }
            out.client_cert_present = !client_chain.empty();
            out.client_chain_len = client_chain.size();
            if (!client_chain.empty()) out.client_leaf_der = client_chain[0];
            ++idx;
        }

        // ClientKeyExchange
        if (idx >= client_msgs.size() || client_msgs[idx].type != 16) return out;
        auto const& cke_body = client_msgs[idx].body;
        if (cke_body.size() != 33 || cke_body[0] != 32) return out;
        auto cke_wire = t::HandshakeDecoder::encode(16, cke_body);
        if (!cke_wire || !append_hs(*cke_wire)) return out;
        ++idx;

        // Compute Extended Master Secret session_hash right AFTER ClientKeyExchange (RFC 7627 §3)
        auto session_hash = transcript->snapshot();
        auto shared = srv_x25519->agree(std::span(cke_body).subspan(1));
        if (!session_hash || !shared) return out;
        auto keys = t::tls12_keys(hash, shared->view(), ch->random, server_random, *session_hash, key_size, 4);
        if (!keys) return out;
        auto block = keys->key_block.view();
        auto srv_read = t::RecordLayer::create_tls12(t::RecordDirection::receive, aead, block.first(key_size), block.subspan(2 * key_size, 4));
        auto srv_write = t::RecordLayer::create_tls12(t::RecordDirection::send, aead, block.subspan(key_size, key_size), block.last(4));
        if (!srv_read || !srv_write) return out;

        // If client sent non-empty Certificate, CertificateVerify MUST follow!
        if (out.client_cert_present) {
            if (idx >= client_msgs.size() || client_msgs[idx].type != 15) return out;
            auto cv_wire = t::HandshakeDecoder::encode(15, client_msgs[idx].body);
            if (!cv_wire || cv_wire->size() < 8) return out;
            out.client_cv_present = true;
            out.cv_scheme = u16(*cv_wire, 4);
            out.raw_cv_wire = *cv_wire;
            out.transcript_before_cv = raw_transcript;

            // Verify client cert chain against client_ca AND verify CertificateVerify signature!
            std::vector<std::span<std::uint8_t const>> chain_views;
            for (auto const& cert : client_chain) chain_views.emplace_back(cert);
            std::array<std::span<std::uint8_t const>, 1> ca_views{client_ca.cert_der};
            if (!t::verify_client_certificate_chain(chain_views, ca_views, client_ca.valid_time)) return out;
            if (!t::verify_tls12_certificate_verify(out.client_leaf_der, offered_schemes, raw_transcript, *cv_wire)) return out;
            if (!append_hs(*cv_wire)) return out;
            ++idx;
        }
        if (idx != client_msgs.size()) return out;

        // Decrypt and verify client Finished
        auto cfin_plain = srv_read->open(enc_client_fin);
        if (!cfin_plain || cfin_plain->type != t::ContentType::handshake || cfin_plain->content.size() != 16 || cfin_plain->content[0] != 20)
            return out;
        auto cfin_hash = transcript->snapshot();
        auto expected_cfin = t::tls12_finished(hash, keys->master, false, *cfin_hash);
        if (!expected_cfin || !c::constant_time_equal(expected_cfin->view(), std::span(cfin_plain->content).subspan(4)))
            return out;
        if (!transcript->append(cfin_plain->content)) return out;

        // Send server ChangeCipherSpec + encrypted Finished
        auto sfin_hash = transcript->snapshot();
        auto sfin_verify = t::tls12_finished(hash, keys->master, true, *sfin_hash);
        auto sfin_wire = t::HandshakeDecoder::encode(20, sfin_verify->view(), 12);
        auto sfin_rec = srv_write->seal(t::ContentType::handshake, *sfin_wire);
        if (!sfin_rec) return out;
        c::Bytes srv_done{20, 3, 3, 0, 1, 1};
        srv_done.insert(srv_done.end(), sfin_rec->begin(), sfin_rec->end());

        for (std::size_t pos = 0; pos < srv_done.size();) {
            auto r = client.feed(std::span<std::uint8_t const>(srv_done).subspan(pos));
            if (!r || !r->consumed) return out;
            pos += r->consumed;
        }
        if (!client.complete()) return out;

        // Verify bidirectional TLS 1.2 application data!
        auto app = client.take_application_records();
        if (!app) return out;
        c::Bytes msg{'t','l','s','1','2','-','m','t','l','s'};
        auto enc1 = app->seal(msg);
        auto dec1 = enc1 ? srv_read->open(*enc1) : std::unexpected(t::RecordError::crypto_error);
        if (!dec1 || dec1->type != t::ContentType::application_data || dec1->content != msg) return out;
        c::Bytes reply{'r','e','p','l','y'};
        auto enc2 = srv_write->seal(t::ContentType::application_data, reply);
        auto dec2 = enc2 ? app->open(*enc2) : std::unexpected(t::RecordError::crypto_error);
        if (!dec2 || *dec2 != reply) return out;

        out.ok = true;
        return out;
    }

    auto test_tls12_mtls_cases(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_ca, TestCert const& inter_ca,
        TestCert const& client_p256, TestCert const& client_p384, TestCert const& client_rsa,
        TestCert const& client_ed25519, TestCert const& chained_leaf) -> bool {
        auto anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der});
        auto now_sec = server_leaf.valid_time;

        auto make_client = [&](t::SharedClientCredential cred) {
            t::Tls12ClientConfig cfg{
                "server.example",
                {},
                anchors,
                c::Bytes{'s','e','r','v','e','r','.','e','x','a','m','p','l','e'},
                t::PeerNameKind::dns,
                now_sec,
                cred ? std::optional{std::move(cred)} : std::nullopt
            };
            return t::Tls12Client::create(std::move(cfg));
        };

        // 1. ECDSA P-256 (0x0403) with AES-128-GCM-SHA256
        {
            auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {1, 64}, {0x0403, 0x0503, 0x0804, 0x0401});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0403) return false;
            // Tampered CertificateVerify must fail verify_tls12_certificate_verify
            auto bad_cv = res.raw_cv_wire;
            bad_cv.back() ^= 0x01;
            if (t::verify_tls12_certificate_verify(res.client_leaf_der, std::array<std::uint16_t, 1>{0x0403},
                    res.transcript_before_cv, bad_cv)) return false;
        }

        // 2. ECDSA P-384 (0x0503) with AES-128-GCM-SHA256 (cross-hash: CV uses SHA-384 while PRF uses SHA-256!)
        {
            auto cc = t::ClientCredential::create_pem(client_p384.cert_pem, client_p384.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {64}, {0x0503, 0x0403});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0503) return false;
        }

        // 3. ECDSA P-256 with AES-256-GCM-SHA384 (cross-hash: CV uses SHA-256 while PRF uses SHA-384!)
        {
            auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02c,
                {64}, {0x0403});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0403) return false;
        }

        // 4. RSA-2048 with RSA-PSS (0x0804)
        {
            auto cc = t::ClientCredential::create_pem(client_rsa.cert_pem, client_rsa.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {1, 64}, {0x0804, 0x0401});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0804) return false;
        }

        // 5. RSA-2048 with RSA PKCS#1 v1.5 (0x0401 when server only offers PKCS#1 v1.5)
        {
            auto cc = t::ClientCredential::create_pem(client_rsa.cert_pem, client_rsa.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {1}, {0x0401, 0x0501});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0401) return false;
        }

        // 6. Ed25519 (0x0807)
        {
            auto cc = t::ClientCredential::create_pem(client_ed25519.cert_pem, client_ed25519.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {64}, {0x0807, 0x0403});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.cv_scheme != 0x0807) return false;
        }

        // 7. Multi-cert chain (leaf + intermediate)
        {
            auto chain_pem = chained_leaf.cert_pem + inter_ca.cert_pem;
            auto cc = t::ClientCredential::create_pem(chain_pem, chained_leaf.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {64}, {0x0403});
            if (!res.ok || !res.client_cert_present || !res.client_cv_present || res.client_chain_len != 2) return false;
        }

        // 8. Empty client Certificate when no credential configured
        {
            auto client = make_client({});
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {1, 64}, {0x0403, 0x0401});
            if (!res.ok || res.client_cert_present || res.client_cv_present) return false;
        }

        // 9. Empty client Certificate when cert type does not match (server wants rsa_sign only, client has ECDSA)
        {
            auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
            auto client = make_client(t::make_shared_client_credential(std::move(*cc)));
            auto res = run_tls12_mtls_handshake(*client, server_leaf, client_ca, 0xc02b,
                {1}, {0x0401});
            if (!res.ok || res.client_cert_present || res.client_cv_present) return false;
        }

        // 10. TLS 1.2 CertificateRequest codec negative cases
        {
            // Empty cert_types -> malformed
            if (t::parse_tls12_certificate_request(c::Bytes{0, 0, 2, 4, 3, 0, 0})) return false;
            // Odd sig_algs length -> malformed
            if (t::parse_tls12_certificate_request(c::Bytes{1, 64, 0, 3, 4, 3, 1, 0, 0})) return false;
            // Trailing byte -> malformed
            if (t::parse_tls12_certificate_request(c::Bytes{1, 64, 0, 2, 4, 3, 0, 0, 0xff})) return false;
        }
        return true;
    }
}

auto main() -> int {
    auto server_ca = mtls_test::make_ca("TLS12 Server Root CA");
    auto server_leaf = mtls_test::make_leaf("server.example", "DNS:server.example", true, KeyKind::ecdsa_p256, server_ca);
    auto client_ca = mtls_test::make_ca("TLS12 Client Root CA");
    auto inter_ca = mtls_test::make_intermediate_ca("TLS12 Client Inter CA", client_ca);
    auto client_p256 = mtls_test::make_leaf("bob-p256", {}, false, KeyKind::ecdsa_p256, client_ca);
    auto client_p384 = mtls_test::make_leaf("bob-p384", {}, false, KeyKind::ecdsa_p384, client_ca);
    auto client_rsa = mtls_test::make_leaf("bob-rsa", {}, false, KeyKind::rsa_2048, client_ca);
    auto client_ed25519 = mtls_test::make_leaf("bob-ed25519", {}, false, KeyKind::ed25519, client_ca);
    auto chained_leaf = mtls_test::make_leaf("bob-chained", {}, false, KeyKind::ecdsa_p256, inter_ca);

    if (!test_tls12_mtls_cases(server_ca, server_leaf, client_ca, inter_ca,
            client_p256, client_p384, client_rsa, client_ed25519, chained_leaf)) return 1;
    std::println("TLS 1.2 Client mTLS handshake tests passed");
}
