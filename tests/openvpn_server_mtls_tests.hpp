#pragma once

namespace ovpn_srv_mtls_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    struct TestPki {
        fs::path ca_crt, srv_crt, srv_key, cli_crt, cli_key, rogue_crt, rogue_key;
        fs::path v2_srv_key, v2_cli_key, static_key;
        std::array<std::uint8_t, 32> srv_sha256{};
    };

    inline auto run_cmd(std::string const& cmd, std::string_view label) -> void {
        require(std::system(cmd.c_str()) == 0, label);
    }

    inline auto generate_test_pki(fs::path const& dir) -> TestPki {
        TestPki p;
        fs::path ca_key = dir / "mtls_ca.key";
        p.ca_crt = dir / "mtls_ca.crt";
        p.srv_key = dir / "mtls_srv.key";
        fs::path srv_csr = dir / "mtls_srv.csr";
        p.srv_crt = dir / "mtls_srv.crt";
        fs::path srv_ext = dir / "mtls_srv.ext";
        p.cli_key = dir / "mtls_cli.key";
        fs::path cli_csr = dir / "mtls_cli.csr";
        p.cli_crt = dir / "mtls_cli.crt";
        fs::path cli_ext = dir / "mtls_cli.ext";
        fs::path rca_key = dir / "rogue_ca.key", rca_crt = dir / "rogue_ca.crt", r_csr = dir / "rogue.csr";
        p.rogue_key = dir / "rogue_cli.key";
        p.rogue_crt = dir / "rogue_cli.crt";

        write_secret_file(srv_ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n");
        write_secret_file(cli_ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n");

        run_cmd(std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' "
            "-days 2 -nodes -subj /CN=NexusTestCA -addext 'basicConstraints=critical,CA:TRUE' "
            "-addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1",
            ca_key.string(), p.ca_crt.string()), "gen root CA");
        run_cmd(std::format(
            "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' "
            "-nodes -subj /CN=localhost >/dev/null 2>&1 && "
            "openssl x509 -req -in '{}' -CA '{}' -CAkey '{}' -CAcreateserial -out '{}' -days 2 -extfile '{}' >/dev/null 2>&1",
            p.srv_key.string(), srv_csr.string(), srv_csr.string(), p.ca_crt.string(), ca_key.string(),
            p.srv_crt.string(), srv_ext.string()), "gen server cert");
        run_cmd(std::format(
            "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' "
            "-nodes -subj /CN=vpn-client-mtls >/dev/null 2>&1 && "
            "openssl x509 -req -in '{}' -CA '{}' -CAkey '{}' -CAcreateserial -out '{}' -days 2 -extfile '{}' >/dev/null 2>&1",
            p.cli_key.string(), cli_csr.string(), cli_csr.string(), p.ca_crt.string(), ca_key.string(),
            p.cli_crt.string(), cli_ext.string()), "gen client cert");
        run_cmd(std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' "
            "-days 2 -nodes -subj /CN=RogueCA -addext 'basicConstraints=critical,CA:TRUE' "
            "-addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1 && "
            "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' "
            "-nodes -subj /CN=rogue-client >/dev/null 2>&1 && "
            "openssl x509 -req -in '{}' -CA '{}' -CAkey '{}' -CAcreateserial -out '{}' -days 2 -extfile '{}' >/dev/null 2>&1",
            rca_key.string(), rca_crt.string(), p.rogue_key.string(), r_csr.string(), r_csr.string(),
            rca_crt.string(), rca_key.string(), p.rogue_crt.string(), cli_ext.string()), "gen rogue cert");
        for (auto const& kf : {p.srv_key, p.cli_key, p.rogue_key})
            fs::permissions(kf, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);

        auto scred = tls::load_server_credential(p.srv_crt.string(), p.srv_key.string());
        require(scred.has_value(), "load pki server cred");
        auto dg = crypto::digest(crypto::Hash::sha256, scred->certificate());
        require(dg.has_value() && dg->size() == 32, "hash server cert");
        std::ranges::copy(*dg, p.srv_sha256.begin());

        // Generate tls-crypt-v2 server + wrapped client key PEM files & static key V1.
        openvpn::TlsCryptV2ServerKey v2s;
        openvpn::TlsCryptV2ClientKey v2c;
        require(crypto::random_bytes(v2s.key).has_value() && crypto::random_bytes(v2c.client_key).has_value(), "v2 rng");
        auto wrapped = openvpn::wrap_tls_crypt_v2_client_key(v2s.key, v2c.client_key);
        require(wrapped.has_value(), "wrap tls-crypt-v2 client key");
        v2c.wrapped_key = std::move(*wrapped);
        p.v2_srv_key = dir / "tc_v2_srv.key";
        p.v2_cli_key = dir / "tc_v2_cli.key";
        write_secret_file(p.v2_srv_key, openvpn::format_tls_crypt_v2_server_key_pem(v2s));
        write_secret_file(p.v2_cli_key, openvpn::format_tls_crypt_v2_client_key_pem(v2c));
        p.static_key = dir / "tc_v1.key";
        write_secret_file(p.static_key, "-----BEGIN OpenVPN Static key V1-----\n" + std::string(512, 'b') + "\n-----END OpenVPN Static key V1-----\n");
        return p;
    }

    inline auto extract_tcp4_syn_mss(std::span<std::uint8_t const> pkt) -> std::optional<std::uint16_t> {
        if (pkt.size() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6) return std::nullopt;
        std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
        if (ihl < 20 || pkt.size() < ihl + 20) return std::nullopt;
        std::uint8_t const flags = pkt[ihl + 13];
        if ((flags & 0x02u) == 0) return std::nullopt;
        std::size_t const doff = static_cast<std::size_t>((pkt[ihl + 12] >> 4) & 0x0fu) * 4u;
        if (doff < 20 || pkt.size() < ihl + doff) return std::nullopt;
        std::size_t pos = ihl + 20;
        std::size_t const end = ihl + doff;
        while (pos < end) {
            std::uint8_t const kind = pkt[pos];
            if (kind == 0) break;
            if (kind == 1) { ++pos; continue; }
            if (pos + 1 >= end) break;
            std::uint8_t const len = pkt[pos + 1];
            if (len < 2 || pos + len > end) break;
            if (kind == 2 && len == 4) {
                return static_cast<std::uint16_t>((static_cast<std::uint16_t>(pkt[pos + 2]) << 8) | pkt[pos + 3]);
            }
            pos += len;
        }
        return std::nullopt;
    }

    inline auto make_server_cfg(TestPki const& pki, fs::path const& pw, config::OpenVpnTransport tr,
                                config::OpenVpnTlsAuthMode auth_mode, std::vector<config::OpenVpnCipher> ciphers,
                                std::uint16_t mss_fix = 0) -> config::OpenVpnServerEndpoint {
        config::OpenVpnServerEndpoint sc{};
        sc.listen_host = "127.0.0.1";
        sc.listen_port = 0;
        sc.transport = tr;
        sc.addresses = {"10.42.0.1/24", "fd42::1/64"};
        sc.users = {{"alice", pw.string()}};
        sc.certificate_file = pki.srv_crt.string();
        sc.private_key_file = pki.srv_key.string();
        sc.client_ca_file = pki.ca_crt.string();
        sc.verify_client_certificate = config::ClientCertVerify::require;
        sc.tls_auth_mode = auth_mode;
        if (auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) sc.static_key_file = pki.v2_srv_key.string();
        else if (auth_mode != config::OpenVpnTlsAuthMode::none) sc.static_key_file = pki.static_key.string();
        sc.data_ciphers = std::move(ciphers);
        sc.push.routes = {"192.168.50.0/24"};
        sc.push.dns = {"10.42.0.53", "9.9.9.9"};
        sc.push.search_domains = {"corp.internal"};
        sc.push.ping_s = 10;
        sc.push.ping_restart_s = 60;
        sc.mss_fix = mss_fix;
        return sc;
    }

    // Live UDP openvpn-client <-> OpenVpnServerHost: TLS 1.3 mTLS + peer_fingerprint + tls-crypt-v2 +
    // AES-128-GCM + PUSH_REPLY/PullFilter/VpnDnsSnapshot + live CONTROL_SOFT_RESET_V1 key_id rotation +
    // auth-token reuse + mss_fix + multi-remote failover + explicit_exit_notify!
    inline auto test_live_openvpn_server_udp_full(TestPki const& pki, fs::path const& pw) -> void {
        io::io_context srv_ctx;
        std::mutex cb_mtx;
        std::string seen_user, seen_cn;
        std::atomic<std::uint16_t> seen_syn_mss{0};
        std::atomic<bool> syn_checksum_ok{false};
        std::atomic<std::uint32_t> connected_pid{0};
        MockL3Peer l3;
        std::weak_ptr<relay::endpoints::OpenVpnServerHost> weak_host;

        relay::endpoints::OpenVpnServerCallbacks cbs;
        cbs.issue_auth_token = true;
        cbs.on_client_connected = [&](std::uint32_t pid, std::string_view user, std::optional<std::string_view> cn) {
            connected_pid.store(pid, std::memory_order_release);
            std::lock_guard lk(cb_mtx);
            seen_user = std::string(user);
            seen_cn = cn ? std::string(*cn) : std::string{};
        };
        cbs.on_client_ip = [&](std::uint32_t pid, std::span<std::uint8_t const> pkt) {
            if (auto mss = extract_tcp4_syn_mss(pkt)) {
                seen_syn_mss.store(*mss, std::memory_order_release);
                syn_checksum_ok.store(packet::parse_tcp4(pkt).has_value(), std::memory_order_release);
            }
            if (auto host = weak_host.lock()) {
                l3.on_ip(pkt, [&](std::span<std::uint8_t const> rp) { (void)host->send_ip_to_peer(pid, rp); });
            }
        };

        auto host_res = relay::endpoints::OpenVpnServerHost::create(
            srv_ctx, make_server_cfg(pki, pw, config::OpenVpnTransport::udp,
                config::OpenVpnTlsAuthMode::tls_crypt_v2,
                {config::OpenVpnCipher::aes_128_gcm, config::OpenVpnCipher::aes_256_gcm}, 0), std::move(cbs));
        require(host_res.has_value(), host_res ? "" : "create ovpn udp server: " + host_res.error());
        auto host = *host_res;
        weak_host = host;
        auto port_res = host->start();
        require(port_res.has_value(), port_res ? "" : "start ovpn udp server: " + port_res.error());
        std::uint16_t const live_port = *port_res;
        std::jthread srv_thr([&] { srv_ctx.run_for(12s); });

        // Open a silent dummy UDP socket to act as unreachable remote #1 for failover test.
        Fd dead_udp(::socket(AF_INET, SOCK_DGRAM, 0));
        sockaddr_in da{.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}}; socklen_t dl = sizeof(da);
        require(dead_udp.fd >= 0 && ::bind(dead_udp.fd, reinterpret_cast<sockaddr*>(&da), sizeof(da)) == 0 &&
                ::getsockname(dead_udp.fd, reinterpret_cast<sockaddr*>(&da), &dl) == 0, "bind dummy udp");
        std::uint16_t const dead_port = ntohs(da.sin_port);

        config::OpenVpnClientEndpoint ccfg{};
        ccfg.l3 = {.interface_name = "ovpn-mtls-e2e", .mtu = 1400, .tag = "ovpn-mtls-e2e"};
        ccfg.transport = config::OpenVpnTransport::udp;
        ccfg.cipher = config::OpenVpnCipher::aes_128_gcm;
        ccfg.data_ciphers = {config::OpenVpnCipher::aes_128_gcm};
        ccfg.host = "127.0.0.1";
        ccfg.port = live_port;
        ccfg.servers = {{"127.0.0.1", dead_port, config::OpenVpnTransport::udp},
                        {"127.0.0.1", live_port, config::OpenVpnTransport::udp}};
        ccfg.server_name = "localhost";
        ccfg.ca_file = pki.ca_crt.string();
        ccfg.certificate_sha256 = {pki.srv_sha256};
        ccfg.client_cert_file = pki.cli_crt.string();
        ccfg.client_key_file = pki.cli_key.string();
        ccfg.static_key_file = pki.v2_cli_key.string();
        ccfg.tls_auth_mode = config::OpenVpnTlsAuthMode::tls_crypt_v2;
        ccfg.username = "alice";
        ccfg.password_file = pw.string();
        ccfg.pull_filters = {{config::OpenVpnPullFilterAction::ignore, "route 192.168.50.0"},
                             {config::OpenVpnPullFilterAction::accept, "dhcp-option DNS"}};
        ccfg.route_no_pull = true;
        ccfg.mss_fix = 1320;
        ccfg.reneg_pkts = 4; // Trigger live CONTROL_SOFT_RESET_V1 during traffic!
        ccfg.explicit_exit_notify = 2;
        ccfg.keepalive_s = 10;
        ccfg.connect_timeout_ms = 3200;

        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-mtls-e2e");
        relay::Server relay_srv;
        auto out_idx = relay_srv.add_openvpn(ccfg);
        require(out_idx.has_value() && relay_srv.set_indexed_routes({}, *out_idx).has_value(),
                out_idx ? "set routes" : "add_openvpn: " + out_idx.error());
        auto s5 = relay_srv.start(0, relay::Inbound::socks5, 1);
        require(s5.has_value(), "start socks5");
        std::atomic<bool> rstop{false};
        std::jthread relay_thr([&] { while (!rstop) relay_srv.poll(5ms); relay_srv.stop(); });

        // Stream traffic #1 (connects via multi-remote failover, sets up mTLS + tls-crypt-v2 + AES-128-GCM).
        require(socks5_echo_test(*s5, "mtls-v2-1"), "UDP mTLS+tls-crypt-v2 echo #1");

        // Verify pushed DNS snapshot while tunnel is alive!
        auto dns_snap = relay::endpoints::lookup_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-mtls-e2e");
        require(dns_snap.has_value() && dns_snap->servers == std::vector<std::string>{"10.42.0.53", "9.9.9.9"} &&
                dns_snap->search_domains == std::vector<std::string>{"corp.internal"} && !dns_snap->is_default,
                "VpnDnsSnapshot matches PUSH_REPLY DNS + search domains");

        // Verify client-side MSS clamping (1320 - 40 = 1280) + valid TCP checksum!
        require(seen_syn_mss.load() > 0 && seen_syn_mss.load() <= 1280 && syn_checksum_ok.load(),
                "OpenVPN client mss_fix clamped SYN MSS <= 1280 with valid checksum");

        // Stream additional echoes to drive client-initiated soft-reset (reneg_pkts=4) & wait for promotion!
        for (int i = 2; i <= 6; ++i) {
            require(socks5_echo_test(*s5, "mtls-v2-rekey-" + std::to_string(i)), "echo during live key_id rotation");
            if (host->stats().rekeys_completed >= 1) break;
        }
        auto wait_end = std::chrono::steady_clock::now() + 3s;
        while (host->stats().rekeys_completed == 0 && std::chrono::steady_clock::now() < wait_end) {
            (void)socks5_echo_test(*s5, "mtls-v2-post");
        }
        auto st = host->stats();
        {
            std::lock_guard lk(cb_mtx);
            require(seen_user == "alice" && seen_cn == "vpn-client-mtls", "server verified mTLS client CN + user");
        }
        require(st.handshakes_completed >= 1 && st.mtls_verified_clients >= 1, "mTLS handshake stats");
        require(st.data_rx_packets >= 5 && st.data_tx_packets >= 5, "atomic server UDP data rx/tx packet counters");
        require(st.last_negotiated_cipher == openvpn::Cipher::aes_128_gcm, "negotiated AES-128-GCM");
        require(st.rekeys_completed >= 1 && st.last_active_key_id >= 1, "live CONTROL_SOFT_RESET_V1 key_id rotated");
        require(st.auth_token_rekeys >= 1, "client captured auth-token and reused it during soft-reset");
        // Stream one more echo after rotation to confirm data flows smoothly on new key_id!
        require(socks5_echo_test(*s5, "mtls-v2-after-rotate"), "data flow after key_id rotation");

        // Clean shutdown must emit OCC_EXIT and clear VpnDnsSnapshot!
        rstop = true;
        relay_thr.join();
        require(!relay::endpoints::lookup_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-mtls-e2e").has_value(), "VpnDnsSnapshot cleared on stop");
        auto exit_wait = std::chrono::steady_clock::now() + 1s;
        while (host->stats().exit_notifies_received == 0 && std::chrono::steady_clock::now() < exit_wait) {
            std::this_thread::yield();
        }
        require(host->stats().exit_notifies_received >= 1, "explicit_exit_notify OCC_EXIT received by server");
        host->stop();
        srv_ctx.stop();
        srv_thr.join();
    }

    // Live TCP openvpn-client <-> OpenVpnServerHost: TLS 1.3 mTLS + tls-crypt + CHACHA20-POLY1305 +
    // server-initiated trigger_rekey + server-side mss_fix!
    inline auto test_live_openvpn_server_tcp_rekey(TestPki const& pki, fs::path const& pw) -> void {
        io::io_context srv_ctx;
        std::atomic<std::uint32_t> connected_pid{0};
        std::atomic<std::uint16_t> seen_syn_mss{0};
        MockL3Peer l3;
        std::weak_ptr<relay::endpoints::OpenVpnServerHost> weak_host;

        relay::endpoints::OpenVpnServerCallbacks cbs;
        cbs.issue_auth_token = true;
        cbs.on_client_connected = [&](std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
            connected_pid.store(pid, std::memory_order_release);
        };
        cbs.on_client_ip = [&](std::uint32_t pid, std::span<std::uint8_t const> pkt) {
            if (auto mss = extract_tcp4_syn_mss(pkt)) seen_syn_mss.store(*mss, std::memory_order_release);
            if (auto host = weak_host.lock()) {
                l3.on_ip(pkt, [&](std::span<std::uint8_t const> rp) { (void)host->send_ip_to_peer(pid, rp); });
            }
        };

        auto host_res = relay::endpoints::OpenVpnServerHost::create(
            srv_ctx, make_server_cfg(pki, pw, config::OpenVpnTransport::tcp,
                config::OpenVpnTlsAuthMode::tls_crypt, {config::OpenVpnCipher::chacha20_poly1305}, 1260), std::move(cbs));
        require(host_res.has_value(), "create ovpn tcp server");
        auto host = *host_res;
        weak_host = host;
        auto port_res = host->start();
        require(port_res.has_value(), "start ovpn tcp server");
        std::jthread srv_thr([&] { srv_ctx.run_for(10s); });

        config::OpenVpnClientEndpoint ccfg{};
        ccfg.l3 = {.mtu = 1400};
        ccfg.transport = config::OpenVpnTransport::tcp;
        ccfg.cipher = config::OpenVpnCipher::chacha20_poly1305;
        ccfg.data_ciphers = {config::OpenVpnCipher::chacha20_poly1305};
        ccfg.host = "127.0.0.1";
        ccfg.port = *port_res;
        ccfg.server_name = "localhost";
        ccfg.ca_file = pki.ca_crt.string();
        ccfg.certificate_sha256 = {pki.srv_sha256};
        ccfg.client_cert_file = pki.cli_crt.string();
        ccfg.client_key_file = pki.cli_key.string();
        ccfg.static_key_file = pki.static_key.string();
        ccfg.tls_auth_mode = config::OpenVpnTlsAuthMode::tls_crypt;
        ccfg.username = "alice";
        ccfg.password_file = pw.string();
        ccfg.connect_timeout_ms = 4000;

        relay::Server relay_srv;
        auto out_idx = relay_srv.add_openvpn(ccfg);
        require(out_idx.has_value() && relay_srv.set_indexed_routes({}, *out_idx).has_value(), "add tcp ovpn");
        auto s5 = relay_srv.start(0, relay::Inbound::socks5, 1);
        require(s5.has_value(), "start tcp socks5");
        std::atomic<bool> rstop{false};
        std::jthread relay_thr([&] { while (!rstop) relay_srv.poll(5ms); relay_srv.stop(); });

        require(socks5_echo_test(*s5, "tcp-mtls-1"), "TCP mTLS+tls-crypt+chacha20 echo #1");
        require(seen_syn_mss.load() > 0 && seen_syn_mss.load() <= 1220, "OpenVPN server mss_fix clamped SYN <= 1220");
        auto const pid = connected_pid.load(std::memory_order_acquire);
        require(pid != 0 && host->trigger_rekey(pid), "server trigger_rekey");
        auto deadline = std::chrono::steady_clock::now() + 3s;
        while (host->stats().rekeys_completed == 0 && std::chrono::steady_clock::now() < deadline) {
            require(socks5_echo_test(*s5, "tcp-mtls-during-rekey"), "TCP echo during server-initiated rekey");
        }
        auto st = host->stats();
        require(st.rekeys_completed >= 1 && st.auth_token_rekeys >= 1 &&
                st.data_rx_packets >= 2 && st.data_tx_packets >= 2 &&
                st.last_negotiated_cipher == openvpn::Cipher::chacha20_poly1305,
                "TCP server-initiated rekey + auth-token + chacha20 + atomic counters");
        require(socks5_echo_test(*s5, "tcp-mtls-after-rekey"), "TCP echo after rekey");

        rstop = true; relay_thr.join();
        host->stop(); srv_ctx.stop(); srv_thr.join();
    }

    // Negative security tests: missing client cert, rogue client cert, bad peer_fingerprint, PullFilter reject.
    inline auto test_live_openvpn_security_rejections(TestPki const& pki, fs::path const& pw) -> void {
        io::io_context srv_ctx;
        MockL3Peer l3;
        std::weak_ptr<relay::endpoints::OpenVpnServerHost> weak_host;
        relay::endpoints::OpenVpnServerCallbacks cbs;
        cbs.on_client_ip = [&](std::uint32_t pid, std::span<std::uint8_t const> pkt) {
            if (auto host = weak_host.lock())
                l3.on_ip(pkt, [&](std::span<std::uint8_t const> rp) { (void)host->send_ip_to_peer(pid, rp); });
        };
        auto host_res = relay::endpoints::OpenVpnServerHost::create(
            srv_ctx, make_server_cfg(pki, pw, config::OpenVpnTransport::tcp,
                config::OpenVpnTlsAuthMode::none, {config::OpenVpnCipher::aes_256_gcm}), std::move(cbs));
        require(host_res.has_value(), "create neg ovpn server");
        auto host = *host_res; weak_host = host;
        auto port_res = host->start(); require(port_res.has_value(), "start neg ovpn server");
        std::jthread srv_thr([&] { srv_ctx.run_for(10s); });

        auto base_cli = [&]() {
            config::OpenVpnClientEndpoint c{};
            c.transport = config::OpenVpnTransport::tcp;
            c.host = "127.0.0.1"; c.port = *port_res; c.server_name = "localhost";
            c.ca_file = pki.ca_crt.string(); c.username = "alice"; c.password_file = pw.string();
            c.connect_timeout_ms = 1200;
            return c;
        };
        // 1. Missing client cert rejected by mTLS server.
        run_vpn_relay_check([&](relay::Server& s) { return s.add_openvpn(base_cli()); }, "ovpn-no-cert", false);
        // 2. Rogue untrusted client cert rejected by mTLS server.
        {
            auto c = base_cli();
            c.client_cert_file = pki.rogue_crt.string(); c.client_key_file = pki.rogue_key.string();
            run_vpn_relay_check([&](relay::Server& s) { return s.add_openvpn(c); }, "ovpn-rogue-cert", false);
        }
        // 3. Wrong peer_fingerprint pin rejected by client.
        {
            auto c = base_cli();
            c.client_cert_file = pki.cli_crt.string(); c.client_key_file = pki.cli_key.string();
            auto bad_pin = pki.srv_sha256; bad_pin[0] ^= 0xff;
            c.certificate_sha256 = {bad_pin};
            run_vpn_relay_check([&](relay::Server& s) { return s.add_openvpn(c); }, "ovpn-bad-pin", false);
        }
        // 4. PullFilter reject on pushed option fails closed.
        {
            auto c = base_cli();
            c.client_cert_file = pki.cli_crt.string(); c.client_key_file = pki.cli_key.string();
            c.pull_filters = {{config::OpenVpnPullFilterAction::reject, "dhcp-option DNS"}};
            run_vpn_relay_check([&](relay::Server& s) { return s.add_openvpn(c); }, "ovpn-pull-reject", false);
        }
        host->stop(); srv_ctx.stop(); srv_thr.join();
    }
}
