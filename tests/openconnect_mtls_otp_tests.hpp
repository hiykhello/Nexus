#pragma once

namespace oc_mtls_otp_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    inline auto run_oc_mtls_otp_server(
        io::tcp_acceptor& acc, tls::ServerCredential const& scred, tls::ServerClientAuthConfig cli_auth,
        config::OpenConnectTokenMode token_mode, std::atomic<bool>& stop,
        std::atomic<bool>& verified_cn_ok, std::atomic<bool>& verified_otp_ok) -> capy::task<> {
        constexpr std::string_view kSecretAscii = "12345678901234567890";
        auto sec_bytes = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(kSecretAscii.data()), kSecretAscii.size());
        for (int step = 0; step < 3 && !stop; ++step) {
            auto [ec, sock] = co_await acc.accept();
            if (ec) co_return;
            auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 4000, {}, std::string_view{}, {}, cli_auth);
            if (!hs) co_return;
            auto res = co_await tls::detail::server_handshake(sock, *hs);
            if (!res) co_return;
            auto const& peer_cert = res->peer_certificate;
            if (!peer_cert || peer_cert->common_name != "vpn-client-mtls") co_return;
            verified_cn_ok = true;
            tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
            tls::detail::ByteStream<io::tcp_socket> tls_stream(app);
            std::string req;
            std::array<std::uint8_t, 4096> b{};
            while (req.find("\r\n\r\n") == req.npos) {
                auto r = co_await tls_stream.read(b);
                if (!r || *r == 0) co_return;
                req.append(reinterpret_cast<char const*>(b.data()), *r);
            }
            if (step < 2) {
                while (!req.contains("</config-auth>")) {
                    auto r = co_await tls_stream.read(b);
                    if (!r || *r == 0) break;
                    req.append(reinterpret_cast<char const*>(b.data()), *r);
                }
                std::string xml;
                if (step == 0) {
                    xml = token_mode == config::OpenConnectTokenMode::totp
                        ? "<config-auth><auth id=\"main\"/><opaque>mfa-op</opaque>"
                          "<form><input type=\"password\" name=\"password\"/><input type=\"password\" name=\"secondary_password\"/></form></config-auth>"
                        : "<config-auth><auth id=\"main\"/><opaque>hotp-op</opaque>"
                          "<message>Enter HOTP token</message><form><input type=\"text\" name=\"answer\"/></form></config-auth>";
                } else {
                    bool otp_match = false;
                    if (token_mode == config::OpenConnectTokenMode::totp) {
                        auto const t_now = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count();
                        for (std::int64_t delta : {-30, 0, 30}) {
                            auto exp = relay::endpoints::generate_totp(sec_bytes, t_now + delta, 30, 8, relay::endpoints::OtpHash::sha256);
                            if (exp && req.contains("<secondary_password>" + *exp + "</secondary_password>")) otp_match = true;
                        }
                        otp_match = otp_match && req.contains("<password>s3cr3t</password>") && req.contains("X-Client-Cert-SHA256:");
                    } else {
                        otp_match = req.contains("<answer>254676</answer>") && req.contains("X-Client-Cert-SHA256:");
                    }
                    if (!otp_match) co_return;
                    verified_otp_ok = true;
                    xml = "<config-auth><auth id=\"success\"/><session-token>oc-mtls-tok</session-token></config-auth>";
                }
                auto h = std::format("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", xml.size(), xml);
                (void)co_await tls_stream.send(std::span(reinterpret_cast<std::uint8_t const*>(h.data()), h.size()));
                (void)co_await tls_stream.close_output();
            } else {
                if (!req.contains("CONNECT /CSCOSSLC/tunnel") || !req.contains("Cookie: webvpn=oc-mtls-tok")) co_return;
                constexpr std::string_view kOkHdr =
                    "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.77\r\n"
                    "X-CSTP-MTU: 1380\r\nX-CSTP-DPD: 30\r\nX-CSTP-Keepalive: 20\r\n"
                    "X-CSTP-DNS: 10.99.0.53\r\nX-CSTP-DNS: 1.1.1.1\r\n"
                    "X-CSTP-Default-Domain: oc.corp.local\r\nX-CSTP-Split-DNS: dev.corp.local\r\n\r\n";
                if (!co_await tls_stream.send(std::span(reinterpret_cast<std::uint8_t const*>(kOkHdr.data()), kOkHdr.size()))) co_return;
                auto hdr_end = req.find("\r\n\r\n") + 4;
                std::vector<std::uint8_t> rx(req.begin() + static_cast<std::ptrdiff_t>(hdr_end), req.end());
                MockL3Peer l3;
                std::vector<std::vector<std::uint8_t>> replies;
                while (!stop) {
                    for (;;) {
                        auto d = openconnect::decode_cstp_frame(rx);
                        if (!d) { if (d.error() == "incomplete") break; co_return; }
                        auto [fr, used] = std::move(*d);
                        rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(used));
                        if (fr.type == openconnect::CstpType::data) {
                            replies.clear();
                            l3.on_ip(fr.payload, [&](std::span<std::uint8_t const> rp) {
                                if (auto r = openconnect::encode_cstp_frame(openconnect::CstpType::data, rp)) replies.push_back(std::move(*r));
                            });
                            for (auto const& r : replies) if (!co_await tls_stream.send(r)) co_return;
                        }
                    }
                    auto r = co_await tls_stream.read(b);
                    if (!r || *r == 0) break;
                    rx.insert(rx.end(), b.begin(), b.begin() + static_cast<std::ptrdiff_t>(*r));
                }
            }
        }
    }

    inline auto run_oc_neg_server(
        io::tcp_acceptor& acc, tls::ServerCredential const& scred, tls::ServerClientAuthConfig cli_auth,
        std::atomic<bool>& stop) -> capy::task<> {
        for (int i = 0; i < 4 && !stop; ++i) {
            auto [ec, sock] = co_await acc.accept();
            if (ec) break;
            auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 2000, {}, std::string_view{}, {}, cli_auth);
            if (hs) (void)co_await tls::detail::server_handshake(sock, *hs);
            sock.close();
        }
    }

    inline auto run_dtls12_udp_mock(
        io::udp_socket& udp_srv, std::array<std::uint8_t, 48> sec,
        std::atomic<bool>& stop, std::atomic<bool>& blackhole_udp, std::atomic<int>& dtls_rx) -> capy::task<> {
        openconnect::DtlsTransport dsrv;
        if (!dsrv.init({openconnect::DtlsVersion::dtls1_2, openconnect::DtlsCipher::aes_128_gcm, true,
                        {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}, sec, 1380})) co_return;
        std::array<std::uint8_t, 4096> ub{};
        MockL3Peer dl3;
        while (!stop) {
            io::endpoint cli{};
            auto [uec, n] = co_await udp_srv.recv_from(capy::mutable_buffer(ub.data(), ub.size()), cli);
            if (uec) break;
            if (blackhole_udp.load(std::memory_order_acquire)) continue;
            auto dg = std::span(ub).first(n);
            if (!dsrv.established()) {
                if (auto outs = dsrv.on_handshake_datagram(dg)) {
                    for (auto const& o : *outs) (void)co_await udp_srv.send_to(capy::const_buffer(o.data(), o.size()), cli);
                }
            } else if (auto fr = dsrv.open_tunnel_frame(dg); fr && fr->type == openconnect::CstpType::data) {
                ++dtls_rx;
                std::vector<std::vector<std::uint8_t>> replies;
                dl3.on_ip(fr->payload, [&](std::span<std::uint8_t const> rp) {
                    if (auto s = dsrv.seal_tunnel_frame(openconnect::CstpType::data, rp)) replies.push_back(std::move(*s));
                });
                for (auto const& s : replies) (void)co_await udp_srv.send_to(capy::const_buffer(s.data(), s.size()), cli);
            }
        }
    }

    inline auto run_dtls12_cstp_mock(
        io::io_context& mctx, io::tcp_acceptor& acc, io::udp_socket& udp_srv, std::uint16_t dtls_port,
        tls::ServerCredential const& scred, std::atomic<bool>& stop, std::atomic<bool>& blackhole_udp,
        std::atomic<int>& dtls_rx, std::atomic<int>& cstp_rx) -> capy::task<> {
        auto [ec, sock] = co_await acc.accept();
        if (ec) co_return;
        auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 4000);
        if (!hs) co_return;
        auto res = co_await tls::detail::server_handshake(sock, *hs);
        if (!res) co_return;
        tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
        tls::detail::ByteStream<io::tcp_socket> tls_stream(app);
        std::string req;
        std::array<std::uint8_t, 4096> b{};
        while (req.find("\r\n\r\n") == req.npos) {
            auto r = co_await tls_stream.read(b);
            if (!r || *r == 0) co_return;
            req.append(reinterpret_cast<char const*>(b.data()), *r);
        }
        auto sec = parse_dtls_secret_hdr(req);
        if (!sec) co_return;
        auto ok_h = std::format(
            "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.88\r\n"
            "X-CSTP-MTU: 1380\r\nX-CSTP-DPD: 30\r\nX-CSTP-Keepalive: 20\r\n"
            "X-DTLS-Session-ID: 1122334455667788\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES128-GCM-SHA256\r\n"
            "X-DTLS-Port: {}\r\nX-DTLS-MTU: 1380\r\nX-DTLS-DPD: 1\r\n\r\n", dtls_port);
        capy::run_async(mctx.get_executor())(run_dtls12_udp_mock(udp_srv, *sec, stop, blackhole_udp, dtls_rx));
        if (!co_await tls_stream.send(std::span(reinterpret_cast<std::uint8_t const*>(ok_h.data()), ok_h.size()))) co_return;
        auto hdr_end = req.find("\r\n\r\n") + 4;
        std::vector<std::uint8_t> rx(req.begin() + static_cast<std::ptrdiff_t>(hdr_end), req.end());
        MockL3Peer cl3;
        std::vector<std::vector<std::uint8_t>> replies;
        while (!stop) {
            for (;;) {
                auto d = openconnect::decode_cstp_frame(rx);
                if (!d) { if (d.error() == "incomplete") break; co_return; }
                auto [fr, used] = std::move(*d);
                rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(used));
                if (fr.type == openconnect::CstpType::data) {
                    ++cstp_rx;
                    replies.clear();
                    cl3.on_ip(fr.payload, [&](std::span<std::uint8_t const> rp) {
                        if (auto r = openconnect::encode_cstp_frame(openconnect::CstpType::data, rp)) replies.push_back(std::move(*r));
                    });
                    for (auto const& r : replies) if (!co_await tls_stream.send(r)) co_return;
                }
            }
            auto r = co_await tls_stream.read(b);
            if (!r || *r == 0) break;
            rx.insert(rx.end(), b.begin(), b.begin() + static_cast<std::ptrdiff_t>(*r));
        }
    }

    inline auto test_live_openconnect_mtls_otp_and_dns(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& tmp, fs::path const& pw,
        config::OpenConnectTokenMode token_mode) -> void {
        auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
        auto ca_bundle = tls::load_shared_trust_bundle(pki.ca_crt.string());
        require(scred.has_value() && ca_bundle.has_value(), "oc mtls creds");
        tls::ServerClientAuthConfig cli_auth{};
        cli_auth.mode = tls::ClientCertMode::require;
        cli_auth.client_ca_anchors = std::move(*ca_bundle);
        cli_auth.advertise_ca_names = true;

        fs::path otp_file = tmp / (token_mode == config::OpenConnectTokenMode::totp ? "oc_totp.sec" : "oc_hotp.sec");
        write_secret_file(otp_file, token_mode == config::OpenConnectTokenMode::totp
            ? "otpauth://totp/Corp:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=30\n"
            : "otpauth://hotp/Corp:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&counter=5\n");

        io::io_context mock_ctx;
        io::tcp_acceptor acc{mock_ctx};
        require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "oc mtls listen");
        auto const oc_port = acc.local_endpoint().port();
        std::atomic<bool> stop{false}, verified_cn_ok{false}, verified_otp_ok{false};
        capy::run_async(mock_ctx.get_executor())(
            run_oc_mtls_otp_server(acc, *scred, cli_auth, token_mode, stop, verified_cn_ok, verified_otp_ok));
        std::jthread mock_thr([&] { mock_ctx.run_for(6s); });

        std::string const iface = token_mode == config::OpenConnectTokenMode::totp ? "oc-mtls-totp" : "oc-mtls-hotp";
        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, iface);
        config::OpenConnectEndpoint cfg{};
        cfg.l3 = {.interface_name = iface, .mtu = 1380, .tag = iface};
        cfg.host = "127.0.0.1"; cfg.port = oc_port; cfg.server_name = "localhost";
        cfg.ca_file = pki.ca_crt.string(); cfg.certificate_sha256 = {pki.srv_sha256};
        cfg.client_cert_file = pki.cli_crt.string(); cfg.client_key_file = pki.cli_key.string();
        cfg.username = "alice"; cfg.group = "eng"; cfg.password_file = pw.string();
        cfg.token_mode = token_mode; cfg.token_secret_file = otp_file.string();
        cfg.dtls = false; cfg.connect_timeout_ms = 4000;

        relay::Server srv;
        auto idx = srv.add_openconnect(cfg);
        require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "add oc mtls+otp");
        auto s5 = srv.start(0, relay::Inbound::socks5, 1);
        require(s5.has_value(), "start oc mtls+otp");
        std::atomic<bool> rstop{false};
        std::jthread relay_thr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });

        require(socks5_echo_test(*s5, iface), iface + " live echo");
        auto snap = relay::endpoints::lookup_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, iface);
        require(snap.has_value() && snap->servers == std::vector<std::string>{"10.99.0.53", "1.1.1.1"} &&
                snap->search_domains == std::vector<std::string>{"oc.corp.local", "dev.corp.local"} && !snap->is_default,
                iface + " VpnDnsSnapshot");
        rstop = true; relay_thr.join();
        require(!relay::endpoints::lookup_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, iface).has_value(), iface + " VpnDnsSnapshot cleared on stop");
        stop = true; mock_ctx.stop(); mock_thr.join(); acc.close();
        require(verified_cn_ok.load() && verified_otp_ok.load(), iface + " verified mTLS CN + OTP");
    }

    inline auto test_live_openconnect_neg_and_dtls12_fallback(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
        auto ca_bundle = tls::load_shared_trust_bundle(pki.ca_crt.string());
        require(scred.has_value() && ca_bundle.has_value(), "oc neg creds");
        tls::ServerClientAuthConfig cli_auth{};
        cli_auth.mode = tls::ClientCertMode::require;
        cli_auth.client_ca_anchors = std::move(*ca_bundle);

        {
            io::io_context mctx; io::tcp_acceptor acc{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "oc neg listen");
            auto const port = acc.local_endpoint().port();
            std::atomic<bool> stop{false};
            capy::run_async(mctx.get_executor())(run_oc_neg_server(acc, *scred, cli_auth, stop));
            std::jthread mthr([&] { mctx.run_for(5s); });
            config::OpenConnectEndpoint no_cert{.host = "127.0.0.1", .port = port, .server_name = "localhost",
                .ca_file = pki.ca_crt.string(), .username = "alice", .password_file = pw.string(),
                .dtls = false, .connect_timeout_ms = 1200};
            run_vpn_relay_check([&](relay::Server& s) { return s.add_openconnect(no_cert); }, "oc-no-cert", false);
            auto bad_pin = no_cert;
            bad_pin.client_cert_file = pki.cli_crt.string(); bad_pin.client_key_file = pki.cli_key.string();
            auto wrong = pki.srv_sha256; wrong[0] ^= 0xff; bad_pin.certificate_sha256 = {wrong};
            run_vpn_relay_check([&](relay::Server& s) { return s.add_openconnect(bad_pin); }, "oc-bad-pin", false);
            stop = true; mctx.stop(); mthr.join(); acc.close();
        }

        {
            io::io_context mctx; io::tcp_acceptor acc{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "oc fb listen");
            auto const oc_port = acc.local_endpoint().port();
            io::udp_socket udp_srv{mctx};
            require(!udp_srv.open() && !udp_srv.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "oc fb udp");
            auto const dtls_port = udp_srv.local_endpoint().port();
            std::atomic<bool> stop{false}, blackhole_udp{false};
            std::atomic<int> dtls_rx{0}, cstp_rx{0};
            capy::run_async(mctx.get_executor())(
                run_dtls12_cstp_mock(mctx, acc, udp_srv, dtls_port, *scred, stop, blackhole_udp, dtls_rx, cstp_rx));
            std::jthread mthr([&] { mctx.run_for(16s); });

            fs::path ck = pki.ca_crt.parent_path() / "oc_fb_ck";
            write_secret_file(ck, "fb-cookie\n");
            relay::Server srv;
            auto idx = srv.add_openconnect({.host = "127.0.0.1", .port = oc_port, .server_name = "localhost",
                .ca_file = pki.ca_crt.string(), .cookie_file = ck.string(),
                .dtls = true, .dtls_fallback = true, .connect_timeout_ms = 4000});
            require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "add oc dtls12 fb");
            auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "start oc dtls12 fb");
            std::atomic<bool> rstop{false};
            std::jthread relay_thr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });

            auto wait_dtls = std::chrono::steady_clock::now() + 3s;
            while (dtls_rx.load() == 0 && std::chrono::steady_clock::now() < wait_dtls) {
                require(socks5_echo_test(*s5, "oc-dtls12"), "echo over DTLS 1.2");
            }
            require(dtls_rx.load() > 0, "DTLS 1.2 data active");
            blackhole_udp.store(true, std::memory_order_release);
            auto wait_fb = std::chrono::steady_clock::now() + 9s;
            bool cstp_ok = false;
            while (std::chrono::steady_clock::now() < wait_fb) {
                if (socks5_echo_test(*s5, "oc-cstp-fallback") && cstp_rx.load() > 0) { cstp_ok = true; break; }
            }
            require(cstp_ok && cstp_rx.load() > 0, "DTLS 1.2 DPD timeout cleanly fell back to CSTP");
            rstop = true; relay_thr.join();
            stop = true; udp_srv.cancel(); mctx.stop(); mthr.join(); acc.close();
        }
    }
}
