import std;
import crypto;
import tls.certificate_trust;
namespace t = tls;
using Bytes = std::vector<std::uint8_t>;
using View = std::span<std::uint8_t const>;
static auto read(std::string const& name) -> Bytes {
    std::ifstream f("tests/fixtures/tls-trust/" + name + ".der", std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
static auto dns(std::string_view s) -> View { return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()}; }
static auto b64_of(Bytes const& der) -> std::string {
    constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i=0;i<der.size();i+=3) {
        auto remaining=der.size()-i; unsigned value=unsigned(der[i])<<16;
        if (remaining>1) value|=unsigned(der[i+1])<<8; if (remaining>2) value|=der[i+2];
        out+=alphabet[(value>>18)&63]; out+=alphabet[(value>>12)&63];
        out+=remaining>1 ? alphabet[(value>>6)&63] : '='; out+=remaining>2 ? alphabet[value&63] : '=';
    }
    return out;
}
static auto pem_of(Bytes const& der, std::string_view label = "CERTIFICATE") -> std::string {
    auto encoded = b64_of(der);
    std::string out = std::format("-----BEGIN {}-----\n", label);
    for (std::size_t i = 0; i < encoded.size(); i += 64) {
        out += encoded.substr(i, std::min<std::size_t>(64, encoded.size() - i));
        out += '\n';
    }
    return out + std::format("-----END {}-----\n", label);
}
int main() {
    auto root=read("root"), intermediate=read("intermediate"), server=read("server"), client=read("client"), cn=read("cn");
    if (root.empty() || intermediate.empty() || server.empty() || client.empty() || cn.empty()) return 1;
    constexpr std::int64_t valid_time=1798761600;
    std::array<View,2> chain{server,intermediate}; std::array<View,1> anchors{root};
    auto verify=[&](auto c, auto a, auto kind, auto name, auto time) {
        return t::verify_server_certificate_chain(c,a,kind,name,time);
    };
    auto ok=[&](auto name) { return verify(chain,anchors,t::PeerNameKind::dns,dns(name),valid_time).has_value(); };
    if (!ok("server.example") || !ok("one.example.org") || ok("two.one.example.org") || ok("bad.example")) return 2;
    std::array<std::uint8_t,4> ip4{127,0,0,1}, wrong_ip{127,0,0,2};
    std::array<std::uint8_t,16> ip6{}; ip6[15]=1;
    if (!verify(chain,anchors,t::PeerNameKind::ip,ip4,valid_time) || !verify(chain,anchors,t::PeerNameKind::ip,ip6,valid_time) ||
        verify(chain,anchors,t::PeerNameKind::ip,wrong_ip,valid_time)) return 3;
    if (verify(chain,anchors,t::PeerNameKind::dns,dns("cn-only.example"),valid_time)) return 4;
    std::array<View,2> cn_chain{cn,intermediate}, client_chain{client,intermediate};
    if (verify(cn_chain,anchors,t::PeerNameKind::dns,dns("cn-only.example"),valid_time) ||
        verify(client_chain,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 5;
    if (verify(chain,anchors,t::PeerNameKind::dns,dns("server.example"),0) ||
        verify(chain,anchors,t::PeerNameKind::dns,dns("server.example"),2000000000)) return 6;
    std::array<View,1> leaf_only{server}, wrong_anchor{cn};
    if (verify(leaf_only,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time) ||
        verify(chain,wrong_anchor,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 7;
    auto damaged=server; damaged.back()^=1; std::array<View,2> damaged_chain{damaged,intermediate};
    if (verify(damaged_chain,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 8;
    auto trailing=server; trailing.push_back(0); std::array<View,2> invalid_chain{trailing,intermediate};
    auto invalid=verify(invalid_chain,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time);
    if (invalid || invalid.error()!=t::CertificateTrustError::invalid_certificate) return 9;
    std::array<std::uint8_t,4> nul_name{'a',0,'b','c'};
    auto bad=verify(chain,anchors,t::PeerNameKind::dns,nul_name,valid_time);
    if (bad || bad.error()!=t::CertificateTrustError::invalid_input ||
        verify(chain,anchors,t::PeerNameKind::ip,std::span{ip4}.first(3),valid_time) ||
        verify(std::span<View const>{},anchors,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 10;
    std::array<View, 16> full_chain{}; full_chain.fill(intermediate); full_chain[0]=server;
    if (!verify(full_chain,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 22;
    std::array<View, 17> too_many{}; too_many.fill(intermediate);
    std::array<View, 1025> too_many_anchors{}; too_many_anchors.fill(root);
    Bytes too_large(1048577, 0); std::array<View,1> large_chain{too_large};
    if (verify(too_many,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time).error()!=t::CertificateTrustError::invalid_input ||
        verify(chain,too_many_anchors,t::PeerNameKind::dns,dns("server.example"),valid_time).error()!=t::CertificateTrustError::invalid_input ||
        verify(large_chain,anchors,t::PeerNameKind::dns,dns("server.example"),valid_time).error()!=t::CertificateTrustError::invalid_input) return 11;
    auto pem=pem_of(root); auto bundle=t::parse_trust_bundle(pem);
    if (!bundle || bundle->size()!=1 || bundle->front()!=root) return 12;
    std::array<View,1> parsed_anchor{bundle->front()};
    if (!verify(chain,parsed_anchor,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 13;
    if (t::parse_trust_bundle(pem+pem) || t::parse_trust_bundle(pem+"garbage") ||
        t::parse_trust_bundle(pem.substr(0,pem.size()-15)) || t::parse_trust_bundle(" \n") ||
        t::parse_trust_bundle("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n") ||
        t::parse_trust_bundle(std::string(4194305,' '))) return 14;
    auto appended=root; appended.push_back(0);
    auto concatenated=root; concatenated.insert(concatenated.end(),server.begin(),server.end());
    if (t::parse_trust_bundle(pem_of(appended)) || t::parse_trust_bundle(pem_of(concatenated))) {
        std::cerr << "trust bundle accepted trailing DER data\n"; return 18;
    }
    if (t::load_trust_bundle("/dev/null") || t::load_trust_bundle(std::string_view{"bad\0path",8}) || t::load_trust_bundle("/this/path/does/not/exist")) return 15;
    auto system=t::load_trust_bundle("/etc/ssl/certs/ca-certificates.crt");
    if (std::filesystem::exists("/etc/ssl/certs/ca-certificates.crt")) {
        if (!system || system->empty() || system->size()>1024) { std::cerr << "system bundle failed: " << (system ? -1 : static_cast<int>(system.error())) << "\n"; return 16; }
        std::vector<View> many; many.push_back(root);
        for (auto const& cert:*system) { if (many.size()==1024) break; many.emplace_back(cert); }
        if (!verify(chain,many,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 17;
        std::cout << "loaded " << system->size() << " system trust anchors\n";
    }
    auto has_system_bundle=[]() -> bool {
#if defined(_WIN32) || defined(__APPLE__)
        return true;
#else
        if (char const* env=std::getenv("SSL_CERT_FILE"); env && env[0]=='/' && std::filesystem::exists(env)) return true;
        for (auto p:{"/etc/ssl/certs/ca-certificates.crt","/etc/pki/tls/certs/ca-bundle.crt",
                     "/etc/ssl/ca-bundle.pem","/etc/ssl/cert.pem","/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"})
            if (std::filesystem::exists(p)) return true;
        return false;
#endif
    };
    if (has_system_bundle()) {
        auto auto_system=t::load_system_trust_bundle();
        if (!auto_system || auto_system->empty() || auto_system->size()>1024) {
            std::cerr << "load_system_trust_bundle failed: " << (auto_system ? -1 : static_cast<int>(auto_system.error())) << "\n";
            return 19;
        }
        std::vector<View> auto_many; auto_many.push_back(root);
        for (auto const& cert:*auto_system) { if (auto_many.size()==1024) break; auto_many.emplace_back(cert); }
        if (!verify(chain,auto_many,t::PeerNameKind::dns,dns("server.example"),valid_time)) return 20;
        auto s1=t::load_shared_system_trust_bundle();
        auto s2=t::load_shared_system_trust_bundle();
        if (!s1 || !s2 || s1->get()!=s2->get()) return 23;
        if ((*s1)->certificates.empty() ? ((*s1)->views.size()!=1 || !(*s1)->valid_limits)
                                        : ((*s1)->certificates.size()!=auto_system->size())) return 23;
        if (std::filesystem::exists("/etc/ssl/certs/ca-certificates.crt") && !std::getenv("SSL_CERT_FILE")) {
            auto explicit_sys=t::load_shared_trust_bundle("/etc/ssl/certs/ca-certificates.crt");
            if (!explicit_sys || explicit_sys->get()!=s1->get()) return 24;
        }
    }
    // Shared immutable trust-anchor cache: pointer sharing, symlink dedup, content dedup,
    // rapid in-place overwrite invalidation, atomic rename reload, deletion fail-closed, and concurrency.
    {
        auto tmp = std::filesystem::temp_directory_path() /
            ("nexus_trust_cache_test_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(tmp);
        struct Cleanup {
            std::filesystem::path dir;
            ~Cleanup() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        } cleanup{tmp};

        auto pem_root = pem_of(root);
        auto pem_inter = pem_of(intermediate);
        auto ca_a = tmp / "ca_a.pem";
        auto ca_b = tmp / "ca_b.pem";
        auto ca_link = tmp / "ca_link.pem";
        auto write_text = [](std::filesystem::path const& p, std::string const& s) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(s.data(), static_cast<std::streamsize>(s.size()));
            out.flush();
        };
        write_text(ca_a, pem_root);
        write_text(ca_b, pem_root);
        std::filesystem::create_symlink(ca_a, ca_link);

        auto h1 = t::load_shared_trust_bundle(ca_a.string());
        auto h2 = t::load_shared_trust_bundle(ca_a.string());
        auto h_link = t::load_shared_trust_bundle(ca_link.string());
        auto h_dup = t::load_shared_trust_bundle(ca_b.string());
        if (!h1 || !h2 || !h_link || !h_dup) return 25;
        if (h1->get() != h2->get() || h1->get() != h_link->get() || h1->get() != h_dup->get()) return 26;
        if ((*h1)->views.size() != 1 || (*h1)->certificates.front() != root) return 27;

        // 2,000 loads share one immutable instance.
        for (int i = 0; i < 2000; ++i) {
            auto hi = t::load_shared_trust_bundle(ca_a.string());
            if (!hi || hi->get() != h1->get()) return 28;
        }

        // Concurrent loads share one instance cleanly.
        std::atomic<bool> thread_ok{true};
        {
            std::vector<std::jthread> pool;
            for (int t_idx = 0; t_idx < 8; ++t_idx) {
                pool.emplace_back([&] {
                    for (int i = 0; i < 100; ++i) {
                        auto hi = t::load_shared_trust_bundle(ca_a.string());
                        if (!hi || hi->get() != h1->get()) thread_ok.store(false, std::memory_order_relaxed);
                    }
                });
            }
        }
        if (!thread_ok.load()) return 29;

        // Rapid in-place overwrite with different cert (padded with comment/whitespace to identical byte size!) must reload.
        auto pem_alt = pem_inter;
        if (pem_alt.size() < pem_root.size()) pem_alt.append(pem_root.size() - pem_alt.size(), ' ');
        write_text(ca_a, pem_alt);
        auto h_mod = t::load_shared_trust_bundle(ca_a.string());
        if (!h_mod || h_mod->get() == h1->get() || (*h_mod)->certificates.front() != intermediate) return 30;

        // Atomic rename over ca_a must reload cleanly back to root (reusing h1 via content hash while h1 is alive!).
        auto ca_tmp = tmp / "ca_tmp.pem";
        write_text(ca_tmp, pem_root);
        std::filesystem::rename(ca_tmp, ca_a);
        auto h_renamed = t::load_shared_trust_bundle(ca_a.string());
        if (!h_renamed || h_renamed->get() != h1->get() || (*h_renamed)->certificates.front() != root) return 31;

        // Deleting file must fail closed (never return stale cache entry).
        std::filesystem::remove(ca_a);
        auto h_missing = t::load_shared_trust_bundle(ca_a.string());
        if (h_missing || h_missing.error() != t::TrustBundleError::io_error) return 32;
    }
    // Independent SPKI public-key parsing and constant-time leaf SPKI verification.
    {
        auto server_spki = t::extract_certificate_spki_der(server);
        auto cn_spki = t::extract_certificate_spki_der(cn);
        auto client_spki = t::extract_certificate_spki_der(client);
        auto root_spki = t::extract_certificate_spki_der(root);
        if (!server_spki || !cn_spki || !client_spki || !root_spki) return 33;
        auto server_b64 = b64_of(*server_spki);
        auto server_pem = pem_of(*server_spki, "PUBLIC KEY");
        auto parsed_b64 = t::parse_spki_public_key_der("  " + server_b64 + "\r\n");
        auto parsed_pem = t::parse_spki_public_key_der("\n" + server_pem + " ");
        if (!parsed_b64 || !parsed_pem || *parsed_b64 != *server_spki || *parsed_pem != *server_spki) return 34;

        // Valid CRLF/bare-CR/trailing-space PEM and P-256 / P-384 / P-521 / Ed25519 / ML-DSA-44 SPKI vectors.
        constexpr std::string_view kP256B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnpvuZ73kDBsn03QAL1TuxUsrUr0lDcQ6py6Aoy18UZUzQyKwcJcPCWyBOVhLPvjUC9Xhz03DUfrJJp2mP8zAzg==";
        constexpr std::string_view kP384B64 =
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEcl+KRSwUqGVRiqKfrO0T4gLTe+s5y+jqfYDSzC5/Sqrzsuab4o6fJ77kkfg147GxXoV+6IYy5ixaCY4rmCuPgCqP0RREmz5KDHbOETX52sNnWWIQtNTNqrsKfbFNk+wW";
        constexpr std::string_view kP521B64 =
            "MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBSoDC8IJ5RqSvSCc5VUnOiUJbuc4FyMHYJQRzaGbxz3PuUaq/fxForjcMKZK2jIFUmIIkJgX9zbVWMFvCIUKmaWEAd2mX4c5wtDjbar+UM/dojJuR3j8tCR8ZONxpo2/gZhKawVn/95Ig3WZ2YwJxyKEoqeqaoxqnHLeKNSZ3XmCTzSg=";
        constexpr std::string_view kEd25519B64 =
            "MCowBQYDK2VwAyEALFi77TFFdC6XERZKSXIHYHxXQqM97OePJNuchPLzdjw=";
        Bytes mldsa44_valid{0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                            0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00};
        mldsa44_valid.insert(mldsa44_valid.end(), 32, 0x42);
        mldsa44_valid.insert(mldsa44_valid.end(), 1280, 0x55);
        auto p256_spki = t::parse_spki_public_key_der(kP256B64);
        auto p384_spki = t::parse_spki_public_key_der(kP384B64);
        auto p521_spki = t::parse_spki_public_key_der(kP521B64);
        auto mldsa44_spki = t::parse_spki_public_key_der(b64_of(mldsa44_valid));
        auto ed25519_spki = t::parse_spki_public_key_der(
            std::string("-----BEGIN PUBLIC KEY-----  \r\n") + std::string(kEd25519B64) + "\r\n-----END PUBLIC KEY-----\r\n");
        auto ed25519_cr = t::parse_spki_public_key_der(
            std::string("-----BEGIN PUBLIC KEY-----\r") + std::string(kEd25519B64) + "\r-----END PUBLIC KEY-----");
        if (!p256_spki || !p384_spki || !p521_spki || !mldsa44_spki || !ed25519_spki || !ed25519_cr || *ed25519_cr != *ed25519_spki)
            return 35;
        auto sig_rsa = t::spki_required_signature_scheme(*server_spki);
        auto sig_p256 = t::spki_required_signature_scheme(*p256_spki);
        auto sig_p384 = t::spki_required_signature_scheme(*p384_spki);
        auto sig_p521 = t::spki_required_signature_scheme(*p521_spki);
        auto sig_ed = t::spki_required_signature_scheme(*ed25519_spki);
        auto sig_mldsa = t::spki_required_signature_scheme(*mldsa44_spki);
        if (!sig_rsa || *sig_rsa != 0x0804 || !sig_p256 || *sig_p256 != 0x0403 || !sig_p384 || *sig_p384 != 0x0503 ||
            !sig_p521 || *sig_p521 != 0x0603 || !sig_ed || *sig_ed != 0x0807 || !sig_mldsa || *sig_mldsa != 0x0904)
            return 40;
        auto pinned_server = t::PinnedSpki::parse(server_pem);
        if (!pinned_server || pinned_server->required_signature_scheme() != 0x0804 ||
            !t::verify_server_certificate_spki(leaf_only, *pinned_server))
            return 41;

        // Reject malformed, trailing-garbage, oversized, non-canonical, weak, degenerate, and unsupported SPKI inputs.
        constexpr std::string_view kRsa1024B64 =
            "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQGLCKMOx9F7RfbyV9ZR32zK9jDwGLrPtXG2Zj9t0ZdT9BV+8mrDYO3n6ImzNzuLAL6jSoooTuYqeW5rz1SWMCJ7Z6OxP3fKDl3A7dxj+Lvr0IIOOvLT+TlQGUNFhSaQzhquirFRxHbisDfRf3ctxBBmfLE6uNZWJVInjjT6bKYwIDAQAB";
        constexpr std::string_view kRsaE3B64 =
            "MIIBIDANBgkqhkiG9w0BAQEFAAOCAQ0AMIIBCAKCAQEA3vK80JYasnUi+o23PMhcOmvslS+ba9FAxPYEfgkacvsHSAUHRnX6Mt/aqOlMFz3FvGiiRhbXjfgOzhPxruZqXMxY+4cWz04MjxakQbJsKcDBxLjWHnFI9psGNkm0YtKsRhjtp984Em/Q+yrnneSgcA+ebNOYUjgZKzbANNruRbI+ZXg7ODpiNjeiWmo8FUaUqZlYe1z1h3KWWYQs+F1wNBNGu71XcDWm9LNM3MFqibOcyTuE44eHn49A1S3U3trO53YVdkOXae25XXu9thHT/XYwRl58lvF4gI80az1RldlxqEustXWSX4z46+2T+7uoO/nK97LLQCDkI7rFQDbeCQIBAw==";
        constexpr std::string_view kRsaPrimeB64 =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwKdAjmBV2dfKE55KqXmddl6VwNO7T1JSWbkGbmZYpwqe8Kp+1cca7kL2ODaY+Wdp/kxT11IeiczUdfH7JLFO4jW4QMvgczKvgK0FCADiGz++NHxv3QE1+KF8C9WrMmgTEeYYJM/EBxt1HBKvrIvnJf6GvuEKCbM2zSiLYsW0sxmXZ1Go2XkKbKhr9Qm62hTE8ByNxhFC2oWuVuAKAEdDUL3PElrKb/TmGk0h34SaqpPWQ5G6tFQnHuG4vaxorZIZQ35SguLmifJIK/eD84r3kLTJgbj7Kcxg+ZJOoM5JibffFfci0SI/9/MolHhixHK4qr9TcICcxqGzPrz/rikPcwIDAQAB";
        constexpr std::string_view kRsaSmallFactorB64 =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwKdAjmBV2dfKE55KqXmddl6VwNO7T1JSWbkGbmZYpwqe8Kp+1cca7kL2ODaY+Wdp/kxT11IeiczUdfH7JLFO4jW4QMvgczKvgK0FCADiGz++NHxv3QE1+KF8C9WrMmgTEeYYJM/EBxt1HBKvrIvnJf6GvuEKCbM2zSiLYsW0sxmXZ1Go2XkKbKhr9Qm62hTE8ByNxhFC2oWuVuAKAEdDUL3PElrKb/TmGk0h34SaqpPWQ5G6tFQnHuG4vaxorZIZQ35SguLmifJIK/eD84r3kLTJgbj7Kcxg+ZJOoM5JibffFfci0SI/9/MolHhixHK4qr9TcICcxqGzPrz/rikPdQIDAQAB";
        constexpr std::string_view kP256CompressedB64 =
            "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADWT2LGM71KK7LlMGTdwy+GqjHCKMUOUhWa64KfdseVlY=";
        constexpr std::string_view kX25519B64 =
            "MCowBQYDK2VuAyEA1Vvwar7Vs21fgBcH0fTJBdFxhoA5bZVVi/Z5Unn4eWE=";
        constexpr std::string_view kSecp256k1B64 =
            "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE643OFwiqTGo08fg6eBt13CUXAz6lirr7nqnG1WbO4tv2w0dwV7nRnlj63QVDfCzSCnrjlya+L5kkWOHwdfFybw==";
        constexpr std::string_view kEdIdentityB64 =
            "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        constexpr std::string_view kEdOrder2B64 =
            "MCowBQYDK2VwAyEA7P///////////////////////////////////////38=";
        constexpr std::string_view kEdOrder8B64 =
            "MCowBQYDK2VwAyEAxxdqcD1N2E+6PAt2DRBnDyogU/osOczGTsf9d5KsA3o=";
        constexpr std::string_view kEdNonCanonYB64 =
            "MCowBQYDK2VwAyEA7f///////////////////////////////////////38=";
        constexpr std::string_view kEdOffCurveB64 =
            "MCowBQYDK2VwAyEAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        // Degenerate ML-DSA-44 SPKIs: all-zero t1 and all-1023 (0x3ff, t1*2^13 == -1 mod q) t1.
        Bytes mldsa44_zero_t1 = mldsa44_valid;
        std::fill(mldsa44_zero_t1.begin() + 54, mldsa44_zero_t1.end(), std::uint8_t{0x00});
        Bytes mldsa44_neg1_t1 = mldsa44_valid;
        std::fill(mldsa44_neg1_t1.begin() + 54, mldsa44_neg1_t1.end(), std::uint8_t{0xff});
        auto trailing_der = *server_spki;
        trailing_der.push_back(0x00);
        auto truncated_der = *server_spki;
        truncated_der.pop_back();
        auto noncanonical_ed = *ed25519_spki; // 30 2a ... -> 30 81 2a ...
        noncanonical_ed.insert(noncanonical_ed.begin() + 1, 0x81);
        std::string with_nul = server_b64;
        with_nul.push_back('\0');
        for (std::string const& bad_spki : std::vector<std::string>{
                 "",
                 "   \r\n\t ",
                 std::string(16385, 'A'),
                 with_nul,
                 "not!valid!base64",
                 server_b64.substr(0, server_b64.size() - 1),
                 server_b64 + " extra",
                 pem_of(*server_spki, "CERTIFICATE"),
                 pem_of(*server_spki, "RSA PUBLIC KEY"),
                 "-----BEGIN PUBLIC KEY-----" + server_b64 + "-----END PUBLIC KEY-----",
                 server_pem + "garbage",
                 server_pem + server_pem,
                 "prefix\n" + server_pem,
                 "-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----\n",
                 b64_of(trailing_der),
                 pem_of(trailing_der, "PUBLIC KEY"),
                 b64_of(truncated_der),
                 b64_of(noncanonical_ed),
                 std::string(kP256CompressedB64),
                 std::string(kRsa1024B64),
                 std::string(kRsaE3B64),
                 std::string(kRsaPrimeB64),
                 std::string(kRsaSmallFactorB64),
                 std::string(kX25519B64),
                 std::string(kSecp256k1B64),
                 std::string(kEdIdentityB64),
                 std::string(kEdOrder2B64),
                 std::string(kEdOrder8B64),
                 std::string(kEdNonCanonYB64),
                 std::string(kEdOffCurveB64),
                 b64_of(mldsa44_zero_t1),
                 b64_of(mldsa44_neg1_t1),
             }) {
            if (t::parse_spki_public_key_der(bad_spki)) return 36;
        }

        // Leaf SPKI verification accepts matching leaf/self-signed/non-SAN certs without CA/SNI.
        std::array<View, 1> cn_leaf{cn}, root_leaf{root};
        if (!t::verify_server_certificate_spki(leaf_only, *parsed_pem) ||
            !t::verify_server_certificate_spki(leaf_only, *parsed_b64) ||
            !t::verify_server_certificate_spki(cn_leaf, *cn_spki) ||
            !t::verify_server_certificate_spki(root_leaf, *root_spki))
            return 37;

        // Mismatched SPKI fails closed with verification_failed.
        auto mismatch1 = t::verify_server_certificate_spki(leaf_only, *root_spki);
        auto mismatch2 = t::verify_server_certificate_spki(cn_leaf, *p256_spki);
        auto mismatch3 = t::verify_server_certificate_spki(root_leaf, *ed25519_spki);
        if (mismatch1 || mismatch1.error() != t::CertificateTrustError::verification_failed ||
            mismatch2 || mismatch2.error() != t::CertificateTrustError::verification_failed ||
            mismatch3 || mismatch3.error() != t::CertificateTrustError::verification_failed)
            return 38;

        // Malformed/trailing-byte leaf certificate and invalid inputs fail closed.
        auto bad_leaf = t::verify_server_certificate_spki(invalid_chain, *server_spki);
        auto bad_empty = t::verify_server_certificate_spki(std::span<View const>{}, *server_spki);
        auto bad_pin = t::verify_server_certificate_spki(leaf_only, trailing_der);
        auto bad_large = t::verify_server_certificate_spki(large_chain, *server_spki);
        if (bad_leaf || bad_leaf.error() != t::CertificateTrustError::invalid_certificate ||
            bad_empty || bad_empty.error() != t::CertificateTrustError::invalid_input ||
            bad_pin || bad_pin.error() != t::CertificateTrustError::invalid_input ||
            bad_large || bad_large.error() != t::CertificateTrustError::invalid_input)
            return 39;

        // Pin-only leaf verification allows self-signed/unanchored leaf certs when leaf cert or SPKI SHA-256 matches
        // and the leaf is within its validity window, while rejecting expired/wrong/non-leaf pins.
        auto sha256_arr = [](View data) {
            auto d = crypto::digest(crypto::Hash::sha256, data);
            std::array<std::uint8_t, 32> out{};
            if (d && d->size() == 32) std::ranges::copy(*d, out.begin());
            return out;
        };
        auto const leaf_cert_pin = sha256_arr(server);
        auto const leaf_spki_pin = sha256_arr(*server_spki);
        auto const inter_cert_pin = sha256_arr(intermediate);
        auto const wrong_pin = sha256_arr(root);
        std::array<std::array<std::uint8_t, 32>, 1> cert_pins{leaf_cert_pin}, spki_pins{leaf_spki_pin},
            inter_pins{inter_cert_pin}, wrong_pins{wrong_pin};
        if (!t::verify_server_certificate_chain(leaf_only, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), valid_time, cert_pins) ||
            !t::verify_server_certificate_chain(leaf_only, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), valid_time, spki_pins) ||
            t::verify_server_certificate_chain(leaf_only, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), 0, cert_pins) ||
            t::verify_server_certificate_chain(leaf_only, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), 2000000000, cert_pins) ||
            t::verify_server_certificate_chain(leaf_only, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), valid_time, wrong_pins) ||
            t::verify_server_certificate_chain(chain, wrong_anchor, t::PeerNameKind::dns, dns("server.example"), valid_time, inter_pins))
            return 42;
    }
    std::cout << "TLS certificate trust, identity, purpose, cache, SPKI pin and time passed\n";
}
