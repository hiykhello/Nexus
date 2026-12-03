#pragma once

namespace ovpn_otp_dns_tests {
    inline auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL [otp/dns]: " << msg << '\n';
            std::exit(1);
        }
    }

    inline auto test_rfc4226_hotp_vectors() -> void {
        using namespace relay::endpoints;
        // RFC 4226 Appendix D test secret: ASCII "12345678901234567890" (20 bytes).
        constexpr std::string_view kSecret = "12345678901234567890";
        auto sec = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(kSecret.data()), kSecret.size());
        constexpr std::array<std::string_view, 10> kExpected{
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        };
        for (std::uint64_t c = 0; c < kExpected.size(); ++c) {
            auto got = generate_hotp(sec, c, 6, OtpHash::sha1);
            check(got && *got == kExpected[c],
                  "RFC 4226 HOTP C=" + std::to_string(c) + " got=" + (got ? *got : got.error()));
        }
        check(!generate_hotp({}, 0, 6, OtpHash::sha1).has_value(), "HOTP rejects empty secret");
        check(!generate_hotp(sec, 0, 5, OtpHash::sha1).has_value(), "HOTP rejects 5 digits");
        check(!generate_hotp(sec, 0, 9, OtpHash::sha1).has_value(), "HOTP rejects 9 digits");
    }

    inline auto test_rfc6238_totp_vectors() -> void {
        using namespace relay::endpoints;
        // RFC 6238 Appendix B test secrets (20B SHA1, 32B SHA256, 64B SHA512).
        constexpr std::string_view kSha1 = "12345678901234567890";
        constexpr std::string_view kSha256 = "12345678901234567890123456789012";
        constexpr std::string_view kSha512 =
            "1234567890123456789012345678901234567890123456789012345678901234";
        auto as_bytes = [](std::string_view s) {
            return std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(s.data()), s.size());
        };
        struct Vec { std::int64_t t; std::string_view s1, s256, s512; };
        constexpr std::array<Vec, 6> kVecs{{
            {59, "94287082", "46119246", "90693936"},
            {1111111109, "07081804", "68084774", "25091201"},
            {1111111111, "14050471", "67062674", "99943326"},
            {1234567890, "89005924", "91819424", "93441116"},
            {2000000000, "69279037", "90698825", "38618901"},
            {20000000000ll, "65353130", "77737706", "47863826"},
        }};
        for (auto const& v : kVecs) {
            auto g1 = generate_totp(as_bytes(kSha1), v.t, 30, 8, OtpHash::sha1);
            auto g256 = generate_totp(as_bytes(kSha256), v.t, 30, 8, OtpHash::sha256);
            auto g512 = generate_totp(as_bytes(kSha512), v.t, 30, 8, OtpHash::sha512);
            check(g1 && *g1 == v.s1, "RFC 6238 TOTP SHA1 t=" + std::to_string(v.t));
            check(g256 && *g256 == v.s256, "RFC 6238 TOTP SHA256 t=" + std::to_string(v.t));
            check(g512 && *g512 == v.s512, "RFC 6238 TOTP SHA512 t=" + std::to_string(v.t));
        }
        check(!generate_totp(as_bytes(kSha1), -1, 30, 6, OtpHash::sha1).has_value(), "TOTP rejects negative time");
        check(!generate_totp(as_bytes(kSha1), 100, 0, 6, OtpHash::sha1).has_value(), "TOTP rejects zero period");
    }

    inline auto test_otp_parsing_and_xml() -> void {
        using namespace relay::endpoints;
        // Base32 of "12345678901234567890" is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
        auto b32 = parse_otp_secret_file("gezd-gnbv gy3t qojq gezd gnbv gy3t qojq==\n", config::OpenConnectTokenMode::totp);
        check(b32 && b32->secret.size() == 20 && b32->digits == 6 && b32->period_s == 30 && b32->hash == OtpHash::sha1,
              "parse Base32 secret");
        auto code = generate_hotp(b32->secret, 0, 6, b32->hash);
        check(code && *code == "755224", "Base32 secret matches RFC 4226 C=0");

        auto uri = parse_otp_secret_file(
            "otpauth://totp/Corp:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
            config::OpenConnectTokenMode::totp);
        check(uri && uri->hash == OtpHash::sha256 && uri->digits == 8 && uri->period_s == 60, "parse otpauth TOTP URI");
        check(!parse_otp_secret_file(
            "otpauth://hotp/Corp:alice?secret=GEZDGNBVGY3TQOJQ&counter=1",
            config::OpenConnectTokenMode::totp).has_value(), "reject otpauth type mismatch");

        auto kv = parse_otp_secret_file(
            "# comment\nsecret=hex:3132333435363738393031323334353637383930\nhash=sha1\ndigits=6\ncounter=4\n",
            config::OpenConnectTokenMode::hotp);
        check(kv && kv->counter == 4 && kv->secret.size() == 20, "parse key=value hex HOTP file");
        auto c4 = generate_hotp(kv->secret, kv->counter, kv->digits, kv->hash);
        check(c4 && *c4 == "338314", "hex key=value HOTP C=4 matches RFC 4226");

        check(!parse_otp_secret_file("INVALID!@#", config::OpenConnectTokenMode::totp).has_value(), "reject invalid base32");
        check(!parse_otp_secret_file("GEZD==GNBV", config::OpenConnectTokenMode::totp).has_value(), "reject mid-padding base32");

        // Auth form analysis & XML request construction.
        auto h1 = analyze_auth_form("<config-auth><form><input type=\"password\" name=\"password\"/><input type=\"password\" name=\"secondary_password\"/></form></config-auth>");
        check(h1.has_password && h1.has_secondary_password && h1.looks_like_otp_prompt, "analyze secondary_password form");
        openconnect::AuthRequest req{.username = "alice", .password = "p&w", .group = "eng", .opaque = "op1", .client_cert_auth = true, .client_cert_fingerprint_hex = std::string(64, 'a')};
        auto xml1 = build_otp_http_auth_request("gw.example", req, "755224", h1);
        check(xml1.contains("<password>p&amp;w</password>") && xml1.contains("<secondary_password>755224</secondary_password>") &&
              xml1.contains("X-Client-Cert-SHA256: "), "build secondary_password XML");
        auto h2 = analyze_auth_form("<config-auth><message>Enter OTP token</message><form><input type=\"text\" name=\"answer\"/></form></config-auth>");
        check(h2.has_answer && h2.looks_like_otp_prompt, "analyze answer OTP challenge");
        auto xml2 = build_otp_http_auth_request("gw.example", req, "287082", h2);
        check(xml2.contains("<answer>287082</answer>") && !xml2.contains("<secondary_password>"), "build answer XML");
        check(build_otp_http_auth_request("gw.example", req, "123\r\n456", h1).empty(), "reject CRLF in OTP code");
    }

    inline auto test_vpn_dns_registry() -> void {
        using namespace relay::endpoints;
        check(endpoint_dns_key("wg0", "sni.test", "1.2.3.4") == "wg0", "dns key prefers interface_name");
        check(endpoint_dns_key("", "sni.test", "1.2.3.4") == "sni.test", "dns key falls back to server_name");
        check(endpoint_dns_key("", "", "1.2.3.4") == "1.2.3.4", "dns key falls back to host");

        constexpr std::string_view kKey = "__unit_test_vpn_dns__";
        clear_vpn_dns(kKey);
        check(!lookup_vpn_dns(kKey).has_value(), "cleared snapshot missing");
        auto g1 = publish_vpn_dns(kKey, {"10.8.0.53", "1.1.1.1"}, {"corp.local"});
        auto s1 = lookup_vpn_dns(kKey);
        check(g1 > 0 && s1 && s1->generation == g1 && s1->servers.size() == 2 && s1->search_domains.size() == 1,
              "publish & lookup snapshot");
        auto g2 = publish_vpn_dns(kKey, {"9.9.9.9"}, {"new.local"});
        check(g2 > g1, "generation monotonic");
        // Stale generation clear must NOT erase newer snapshot!
        clear_vpn_dns_if_generation(kKey, g1);
        auto s2 = lookup_vpn_dns(kKey);
        check(s2 && s2->generation == g2 && s2->servers == std::vector<std::string>{"9.9.9.9"},
              "stale clear_if_generation preserves newer snapshot");
        clear_vpn_dns_if_generation(kKey, g2);
        check(!lookup_vpn_dns(kKey).has_value(), "matching clear_if_generation clears snapshot");

        // Concurrent thread-safety stress across 4 threads.
        std::vector<std::jthread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([t] {
                std::string k = "__unit_mt_" + std::to_string(t);
                for (int i = 0; i < 100; ++i) {
                    auto g = publish_vpn_dns(k, {"10.0.0." + std::to_string(i & 255)}, {"t.local"});
                    auto snap = lookup_vpn_dns(k);
                    check(snap.has_value(), "mt lookup");
                    clear_vpn_dns_if_generation(k, g);
                }
            });
        }
        workers.clear();
    }

    inline auto run_all() -> void {
        test_rfc4226_hotp_vectors();
        test_rfc6238_totp_vectors();
        test_otp_parsing_and_xml();
        test_vpn_dns_registry();
    }
}
