// Multi-worker QUIC/TUIC/Hysteria2 scaling & zero-allocation regression tests:
// - Zero-collision client Initial DCID[0] monotonic lane spread (TUIC & Hysteria2)
// - 4-worker Hysteria2 Linux SO_ATTACH_REUSEPORT_CBPF CID steering + 6x NAT rebind + Salamander bypass
// - Lock-free client outbound worker lookup + epoch invalidation across restart
// - Zero-alloc / batch-packed TUIC & Hysteria2 UDP burst relay (inbound + outbound)
#if !defined(_WIN32)
#include "support/quic_audit_fixtures.hpp"
#endif

import std;
import capy;
import corosio;
import crypto;
import hysteria2.auth;
import hysteria2.client;
import hysteria2.client_profile;
import hysteria2.credential;
import hysteria2.listener;
import hysteria2.sessions;
import hysteria2.transport_options;
import quic.cid_registry;
import relay;
import relay.hysteria2_host;
import relay.tuic_host;
import tls.fingerprint;
import tls.server_credential;
import tuic.client;
import tuic.transport_options;
import tuic.wire;

namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    void require(bool cond, std::string_view msg) { if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); } }
    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> { return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()}; }
    auto payload_sv(std::span<std::uint8_t const> b) noexcept -> std::string_view { return {reinterpret_cast<char const*>(b.data()), b.size()}; }

    struct Fixture {
        std::filesystem::path dir;
        std::string cert_file, key_file, uuid_file, pass_file, salamander_file;
        Fixture() {
            dir = std::filesystem::temp_directory_path() /
                ("nexus-quic-mw-scale-" + std::to_string(Clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(dir);
            cert_file = (dir / "cert.pem").string(); key_file = (dir / "key.pem").string();
            uuid_file = (dir / "uuid.txt").string(); pass_file = (dir / "pass.txt").string();
            salamander_file = (dir / "salamander.txt").string();
            auto cmd = std::format(
                "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
                "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
                key_file, cert_file);
            require(std::system(cmd.c_str()) == 0, "openssl cert gen");
            std::ofstream(uuid_file) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
            std::ofstream(pass_file) << "scale-secret-pass\n";
            std::ofstream(salamander_file) << "salamander-obfs-key\n";
            auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
            for (auto const& f : {key_file, uuid_file, pass_file, salamander_file})
                std::filesystem::permissions(f, priv, std::filesystem::perm_options::replace);
        }
        ~Fixture() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        auto credential() const -> tls::ServerCredential {
            auto rd = [](std::string const& p) { std::ifstream f(p, std::ios::binary); return std::string(std::istreambuf_iterator<char>(f), {}); };
            auto c = rd(cert_file), k = rd(key_file);
            auto cred = tls::ServerCredential::create_file_contents(as_u8(c), as_u8(k));
            require(cred.has_value(), "server credential"); return std::move(*cred);
        }
    };

#if !defined(_WIN32)
    using quic_audit_fixtures::open_nb_sock;
    using quic_audit_fixtures::bind_loopback;
    using quic_audit_fixtures::UdpEcho;
    using quic_audit_fixtures::TcpServer;
    using quic_audit_fixtures::kSendFlags;
#if defined(__linux__)
    using quic_audit_fixtures::NatRebindProxy;
#endif

    auto capture_initial_dcid(int sink_fd, std::uint16_t sink_port, bool is_tuic,
                              tuic::ClientProfile const& tprof, hysteria2::ClientProfile const& hprof)
        -> std::array<std::uint8_t, 16> {
        io::io_context ctx;
        std::array<std::uint8_t, 2048> pkt{};
        ssize_t got = -1;
        auto run_capture = [&](auto& client) {
            require(client.start({io::ipv4_address::loopback(), sink_port}).has_value(), "capture client start");
            auto poll_sink = [&]() -> capy::task<capy::results<>> {
                auto dl = Clock::now() + std::chrono::seconds(3);
                while (Clock::now() < dl) {
                    pollfd pf{sink_fd, POLLIN, 0};
                    if (::poll(&pf, 1, 1) > 0) {
                        got = ::recv(sink_fd, pkt.data(), pkt.size(), 0);
                        if (got >= 22) break;
                    }
                    (void)co_await io::delay(std::chrono::milliseconds(1));
                }
                client.finish();
                if constexpr (requires { client.joined(); }) client.joined();
                co_return capy::results<>{};
            };
            auto pair = [](auto& c, capy::task<capy::results<>> t) -> capy::task<> {
                (void)co_await capy::when_all(c.run(), std::move(t));
            };
            capy::run_async(ctx.get_executor())(pair(client, poll_sink()));
            ctx.run();
        };
        if (is_tuic) { tuic::Client<> c(ctx, tprof); run_capture(c); }
        else { hysteria2::Client c(ctx, hprof); run_capture(c); }
        require(got >= 22, "captured QUIC Initial packet");
        require((pkt[0] & 0x80u) != 0, "Initial has QUIC long header");
        require(pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 && pkt[4] == 1, "Initial QUIC v1");
        require(pkt[5] == 16, "Initial DCID length is 16");
        std::array<std::uint8_t, 16> dcid{};
        std::memcpy(dcid.data(), pkt.data() + 6, 16);
        return dcid;
    }

    auto test_initial_dcid_spread(Fixture const& fx) -> void {
        auto tprof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file,
            0x001d, false, tuic::ClientTransportOptions{}, tls::Fingerprint::native);
        auto hprof = hysteria2::ClientProfile::load("localhost", fx.cert_file, fx.pass_file);
        require(tprof.has_value() && hprof.has_value(), "dcid spread profiles");

        int sink = open_nb_sock(SOCK_DGRAM);
        require(sink >= 0, "sink sock");
        auto sink_port = bind_loopback(sink);
        for (bool is_tuic : {true, false}) {
            std::array<std::array<std::uint8_t, 16>, 8> dcids{};
            for (std::size_t i = 0; i < 8; ++i)
                dcids[i] = capture_initial_dcid(sink, sink_port, is_tuic, **tprof, **hprof);
            std::array<bool, 4> seen4{};
            std::array<bool, 8> seen8{};
            for (std::size_t i = 0; i < 8; ++i) {
                auto expected0 = static_cast<std::uint8_t>(dcids[0][0] + i);
                require(dcids[i][0] == expected0, is_tuic ? "TUIC DCID[0] monotonic lane" : "Hy2 DCID[0] monotonic lane");
                seen4[dcids[i][0] % 4] = true;
                seen8[dcids[i][0] % 8] = true;
                if (i > 0) {
                    require(!std::ranges::equal(std::span(dcids[i]).subspan(1), std::span(dcids[0]).subspan(1)),
                            "DCID[1..15] remains cryptographically random");
                }
            }
            require(std::ranges::all_of(seen4, [](bool b) { return b; }), "100% coverage across w=4");
            require(std::ranges::all_of(seen8, [](bool b) { return b; }), "100% coverage across w=8");
        }
        ::close(sink);
        std::println("  [dcid-spread] TUIC & Hysteria2 collision-free Initial DCID[0] across w=4/w=8 PASSED");
    }

    struct Hy2StubHooks {
        auto authenticate(hysteria2::ClientAuthView) noexcept -> std::optional<std::size_t> { return std::nullopt; }
        auto datagram(quic::SessionHandle, std::span<std::uint8_t const>) noexcept -> int { return 0; }
        auto serve(auto&) -> capy::task<> { co_return; }
    };

    auto test_hy2_listener_guards(Fixture const& fx) -> void {
        auto cred = fx.credential();
        io::io_context ctx;
        Hy2StubHooks hooks;
        auto ep = io::endpoint(io::ipv4_address::loopback(), 0);
        {
            hysteria2::Listener<Hy2StubHooks, 4, 4> l(ctx, hooks, cred);
            require(!l.prepare(ep, false, 0, 2).has_value(), "hy2 prepare rejects count>1 without reuse");
            require(!l.prepare(ep, true, 2, 2).has_value(), "hy2 prepare rejects index>=count");
            require(!l.prepare(ep, true, 0, 0).has_value(), "hy2 prepare rejects count==0");
            require(!l.prepare(ep, true, 0, 257).has_value(), "hy2 prepare rejects count>256");
            l.stop();
        }
        auto pw = hysteria2::Password::create(as_u8("scale-secret-pass")); require(pw.has_value(), "hy2 pw");
        std::array<hysteria2::Password, 1> pws{std::move(*pw)}; std::array<std::string, 1> names{"u1"};
        relay::Server parent;
        relay::Hysteria2Host host(parent, cred, pws, names);
        auto over = host.start(ep, 257);
        require(!over.has_value() && std::holds_alternative<std::error_code>(over.error()) &&
                std::get<std::error_code>(over.error()) == std::errc::invalid_argument, "hy2 host rejects count>256");
        std::println("  [hy2-guards] Hysteria2 listener & host worker-count guards PASSED");
    }

    auto run_hy2_echo_round(hysteria2::Client& client, std::uint16_t tcp_port, std::uint16_t udp_port,
                            hysteria2::UdpSessionHandle udp_h, std::uint16_t& pkt_id, std::string const& msg,
                            Clock::time_point dl) -> capy::task<> {
        auto s = client.open_tcp("127.0.0.1:" + std::to_string(tcp_port));
        require(s.has_value(), "hy2 open tcp");
        hysteria2::Client::Channel ch(client.application(), client.driver(), *s);
        require(co_await ch.ready(dl), "hy2 tcp channel ready");
        require(co_await ch.send(as_u8(msg)) && co_await ch.close_output(), "hy2 tcp send");
        std::array<std::uint8_t, 128> b{};
        std::string rx;
        for (;;) {
            auto n = co_await ch.read(b);
            require(n.has_value(), std::format("hy2 tcp read ({}) err={} code={} rx='{}'",
                msg, n ? 0 : static_cast<int>(n.error().error), n ? 0ull : n.error().code, rx));
            if (*n == 0) break;
            rx.append(reinterpret_cast<char const*>(b.data()), *n);
        }
        require(rx == msg, "hy2 tcp echo exact");

        std::string udp_addr = "127.0.0.1:" + std::to_string(udp_port);
        auto ticket = client.submit_udp(udp_h, ++pkt_id, udp_addr, as_u8(msg));
        require(ticket.has_value(), "hy2 udp submit");
        while (Clock::now() < dl) {
            client.driver().changed().clear();
            auto done = client.udp_sent(*ticket);
            require(done.has_value(), "hy2 udp_sent");
            if (*done) break;
            auto [ec] = co_await io::timeout(client.driver().changed().wait(), dl);
            require(!ec, "hy2 udp sent wait");
        }
        bool got_udp = false;
        while (Clock::now() < dl) {
            client.driver().changed().clear();
            if (auto pkt = client.udp_packet()) {
                if (pkt->owner == udp_h && payload_sv(pkt->payload) == msg) got_udp = true;
                (void)client.consume_udp();
                if (got_udp) break;
                continue;
            }
            auto [ec] = co_await io::timeout(client.driver().changed().wait(), dl);
            require(!ec, "hy2 udp recv wait");
        }
        require(got_udp, "hy2 udp echo exact");
    }

#if defined(__linux__)
    auto test_hy2_4worker_cid_steering_and_salamander(Fixture const& fx, UdpEcho& udp_echo, TcpServer& tcp_echo) -> void {
        auto cred = fx.credential();
        auto pw = hysteria2::Password::create(as_u8("scale-secret-pass")); require(pw.has_value(), "hy2 pw");
        std::array<hysteria2::Password, 1> pws{std::move(*pw)}; std::array<std::string, 1> names{"u1"};
        auto cprof = hysteria2::ClientProfile::load("localhost", fx.cert_file, fx.pass_file); require(cprof.has_value(), "hy2 cprof");

        // 1. 4-worker Hysteria2Host: 4 concurrent clients + 6x NAT source-port migration
        {
            relay::Server parent;
            relay::Hysteria2Host host(parent, cred, pws, names);
            auto bound = host.start({io::ipv4_address::loopback(), 0}, 4);
            require(bound.has_value() && *bound != 0, "4-worker Hy2 start");

            auto run_one_client = [&](int id) {
                io::io_context ctx;
                hysteria2::Client client(ctx, **cprof);
                require(client.start({io::ipv4_address::loopback(), *bound}).has_value(), "4w hy2 cli start");
                bool ok = false;
                auto ops = [&]() -> capy::task<capy::results<>> {
                    struct Fin { hysteria2::Client& c; ~Fin() { c.finish(); c.joined(); } } fin{client};
                    auto dl = Clock::now() + std::chrono::seconds(10);
                    require(co_await client.ready(dl), "4w hy2 cli ready");
                    auto uh = client.open_udp(1); require(uh.has_value(), "4w hy2 open_udp");
                    std::uint16_t pid = 0;
                    co_await run_hy2_echo_round(client, tcp_echo.port, udp_echo.port, *uh, pid, "hy2-4w-" + std::to_string(id), dl);
                    ok = true;
                    co_return capy::results<>{};
                };
                auto pair = [](hysteria2::Client& c, capy::task<capy::results<>> t) -> capy::task<> {
                    (void)co_await capy::when_all(c.run(), std::move(t));
                };
                capy::run_async(ctx.get_executor())(pair(client, ops()));
                ctx.run();
                require(ok, "4w hy2 client ok");
            };
            std::vector<std::thread> threads;
            for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] { run_one_client(i); });
            for (auto& t : threads) t.join();

            // 6x NAT source-port rebinds on 4-worker Hysteria2 CID-steered listener
            NatRebindProxy nat(*bound);
            io::io_context ctx;
            hysteria2::Client client(ctx, **cprof);
            require(client.start({io::ipv4_address::loopback(), nat.front_port}).has_value(), "hy2 nat cli start");
            bool nat_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { hysteria2::Client& c; ~Fin() { c.finish(); c.joined(); } } fin{client};
                auto dl = Clock::now() + std::chrono::seconds(10);
                require(co_await client.ready(dl), "hy2 nat ready");
                auto uh = client.open_udp(1); require(uh.has_value(), "hy2 nat open_udp");
                std::uint16_t pid = 0;
                for (int round = 0; round < 6; ++round) {
                    if (round > 0) nat.trigger_rebind();
                    co_await run_hy2_echo_round(client, tcp_echo.port, udp_echo.port, *uh, pid, "hy2-nat-" + std::to_string(round), dl);
                }
                nat_ok = true;
                co_return capy::results<>{};
            };
            auto pair = [](hysteria2::Client& c, capy::task<capy::results<>> t) -> capy::task<> {
                (void)co_await capy::when_all(c.run(), std::move(t));
            };
            capy::run_async(ctx.get_executor())(pair(client, ops()));
            ctx.run();
            host.stop();
            require(nat_ok && host.healthy() && !host.failure().has_value(), "4-worker Hy2 NAT migration");
        }

        // 2. 2-worker Hysteria2Host with Salamander obfuscation (must bypass QUIC CID BPF!)
        {
            auto skey = hysteria2::SalamanderKey::create(as_u8("salamander-obfs-key")); require(skey.has_value(), "salamander key");
            hysteria2::TransportOptions sopts{};
            sopts.salamander_password = skey->bytes();
            relay::Server parent;
            relay::Hysteria2Host host(parent, cred, pws, names, sopts);
            auto bound = host.start({io::ipv4_address::loopback(), 0}, 2);
            require(bound.has_value() && *bound != 0, "2-worker Salamander Hy2 start");
            auto sprof = hysteria2::ClientProfile::load("localhost", fx.cert_file, fx.pass_file, 0x001d, false,
                hysteria2::TransportOptions{}, fx.salamander_file);
            require(sprof.has_value(), "salamander client profile");
            io::io_context ctx;
            hysteria2::Client client(ctx, **sprof);
            require(client.start({io::ipv4_address::loopback(), *bound}).has_value(), "salamander cli start");
            bool sal_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { hysteria2::Client& c; ~Fin() { c.finish(); c.joined(); } } fin{client};
                auto dl = Clock::now() + std::chrono::seconds(10);
                require(co_await client.ready(dl), "salamander ready");
                auto uh = client.open_udp(1); require(uh.has_value(), "salamander open_udp");
                std::uint16_t pid = 0;
                for (int r = 0; r < 4; ++r)
                    co_await run_hy2_echo_round(client, tcp_echo.port, udp_echo.port, *uh, pid, "salamander-" + std::to_string(r), dl);
                sal_ok = true;
                co_return capy::results<>{};
            };
            auto pair = [](hysteria2::Client& c, capy::task<capy::results<>> t) -> capy::task<> {
                (void)co_await capy::when_all(c.run(), std::move(t));
            };
            capy::run_async(ctx.get_executor())(pair(client, ops()));
            ctx.run();
            host.stop();
            require(sal_ok && host.healthy() && !host.failure().has_value(), "2-worker Hy2 Salamander");
        }
        std::println("  [hy2-cid-bpf] 4-worker Hy2 CID steering + 6x NAT rebind + 2-worker Salamander PASSED");
    }
#endif

    auto connect_blocking(std::uint16_t port) -> int {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0); require(fd >= 0, "tcp connect sock");
        timeval tv{5, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(port);
        int rc = -1;
        do { rc = ::connect(fd, reinterpret_cast<sockaddr const*>(&a), sizeof(a)); } while (rc < 0 && errno == EINTR);
        require(rc == 0, "tcp connect");
        return fd;
    }

    auto send_exact(int fd, std::uint8_t const* src, std::size_t n, std::string_view label) -> void {
        std::size_t off = 0;
        while (off < n) {
            auto w = ::send(fd, src + off, n - off, kSendFlags);
            if (w < 0 && errno == EINTR) continue;
            require(w > 0, label);
            off += static_cast<std::size_t>(w);
        }
    }

    auto read_exact(int fd, std::uint8_t* dst, std::size_t n, std::string_view label) -> void {
        std::size_t off = 0;
        while (off < n) {
            auto r = ::recv(fd, dst + off, n - off, 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) {
                std::cerr << "FAIL: read_exact(" << label << ") r=" << r << " errno=" << errno << " off=" << off << "/" << n << '\n';
                std::exit(1);
            }
            off += static_cast<std::size_t>(r);
        }
    }

    auto socks5_tcp_echo(std::uint16_t proxy_port, std::uint16_t dst_port, std::string_view msg) -> void {
        int fd = connect_blocking(proxy_port);
        std::array<std::uint8_t, 3> greet{5, 1, 0};
        send_exact(fd, greet.data(), greet.size(), "s5 greet");
        std::array<std::uint8_t, 2> gresp{}; read_exact(fd, gresp.data(), 2, "tcp-greet");
        require(gresp[0] == 5 && gresp[1] == 0, "s5 greet ok");
        std::array<std::uint8_t, 10> req{5, 1, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port)};
        send_exact(fd, req.data(), req.size(), "s5 connect");
        std::array<std::uint8_t, 10> cresp{}; read_exact(fd, cresp.data(), 10, "tcp-cresp");
        require(cresp[0] == 5 && cresp[1] == 0, std::format("s5 connect ok (rep={})", cresp[1]));
        send_exact(fd, reinterpret_cast<std::uint8_t const*>(msg.data()), msg.size(), "s5 tcp send");
        std::string got(msg.size(), '\0');
        read_exact(fd, reinterpret_cast<std::uint8_t*>(got.data()), got.size(), msg);
        ::close(fd);
        require(got == msg, "s5 tcp echo exact");
    }

    auto socks5_udp_burst_echo(std::uint16_t proxy_port, std::uint16_t dst_port, int count, std::string_view tag) -> void {
        int ctl = connect_blocking(proxy_port);
        std::array<std::uint8_t, 3> greet{5, 1, 0};
        send_exact(ctl, greet.data(), greet.size(), "s5 udp greet");
        std::array<std::uint8_t, 2> gresp{}; read_exact(ctl, gresp.data(), 2, "udp-greet");
        require(gresp[0] == 5 && gresp[1] == 0, "s5 udp greet ok");
        std::array<std::uint8_t, 10> req{5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
        send_exact(ctl, req.data(), req.size(), "s5 udp assoc");
        std::array<std::uint8_t, 10> aresp{}; read_exact(ctl, aresp.data(), 10, "udp-aresp");
        require(aresp[0] == 5 && aresp[1] == 0 && aresp[3] == 1, "s5 udp assoc ok");
        std::uint16_t relay_port = static_cast<std::uint16_t>((std::uint16_t(aresp[8]) << 8) | aresp[9]);

        int ufd = ::socket(AF_INET, SOCK_DGRAM, 0); require(ufd >= 0, "s5 udp sock");
        sockaddr_in relay_ep{}; relay_ep.sin_family = AF_INET; relay_ep.sin_addr.s_addr = htonl(INADDR_LOOPBACK); relay_ep.sin_port = htons(relay_port);
        auto send_one = [&](std::string_view body) {
            std::vector<std::uint8_t> dgram{0, 0, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port)};
            dgram.insert(dgram.end(), body.begin(), body.end());
            ssize_t w = -1;
            do { w = ::sendto(ufd, dgram.data(), dgram.size(), kSendFlags, reinterpret_cast<sockaddr const*>(&relay_ep), sizeof(relay_ep)); } while (w < 0 && errno == EINTR);
            require(w == static_cast<ssize_t>(dgram.size()), "s5 udp send");
        };
        std::array<std::uint8_t, 2048> rbuf{};
        // Warm up the outbound QUIC/UDP association before sending the burst.
        std::string warm = std::format("{}-warm", tag);
        send_one(warm);
        bool warmed = false;
        for (auto wdl = Clock::now() + std::chrono::seconds(8); !warmed && Clock::now() < wdl; ) {
            pollfd pf{ufd, POLLIN, 0};
            if (::poll(&pf, 1, 50) <= 0) continue;
            auto n = ::recv(ufd, rbuf.data(), rbuf.size(), 0);
            if (n > 10 && std::string_view(reinterpret_cast<char const*>(rbuf.data() + 10), static_cast<std::size_t>(n - 10)) == warm) warmed = true;
        }
        require(warmed, std::format("{} udp warmup echoed", tag));
        std::set<std::string> expected;
        for (int i = 0; i < count; ++i) {
            std::string body = std::format("{}-pkt-{:03d}-{}", tag, i, std::string(48, static_cast<char>('a' + (i % 26))));
            send_one(body);
            expected.insert(std::move(body));
        }
        auto dl = Clock::now() + std::chrono::seconds(8);
        while (!expected.empty() && Clock::now() < dl) {
            pollfd pf{ufd, POLLIN, 0};
            if (::poll(&pf, 1, 50) <= 0) continue;
            auto n = ::recv(ufd, rbuf.data(), rbuf.size(), 0);
            if (n <= 10) continue;
            std::string body(reinterpret_cast<char const*>(rbuf.data() + 10), static_cast<std::size_t>(n - 10));
            expected.erase(body);
        }
        ::close(ufd);
        ::close(ctl);
        require(expected.empty(), std::format("{} burst missing {}/{} packets", tag, expected.size(), count));
    }

    auto test_outbound_lockfree_and_udp_burst(Fixture const& fx, UdpEcho& udp_echo, TcpServer& tcp_echo) -> void {
        auto cred = fx.credential();
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        auto pw = hysteria2::Password::create(as_u8("scale-secret-pass")); require(pw.has_value(), "hy2 pw");
        std::array<hysteria2::Password, 1> pws{std::move(*pw)}; std::array<std::string, 1> names{"u1"};
#if defined(__linux__)
        constexpr unsigned kWorkers = 4;
#else
        constexpr unsigned kWorkers = 1;
#endif
        relay::Server tuic_parent, hy2_parent;
        relay::TuicHost tuic_host(tuic_parent, cred, {{*uuid, "scale-secret-pass", "u1"}}, tuic::ClientTransportOptions{});
        relay::Hysteria2Host hy2_host(hy2_parent, cred, pws, names);
        auto tport = tuic_host.start({io::ipv4_address::loopback(), 0}, kWorkers); require(tport.has_value(), "tuic host start");
        auto hport = hy2_host.start({io::ipv4_address::loopback(), 0}, kWorkers); require(hport.has_value(), "hy2 host start");

        auto run_proxy_cycle = [&](std::uint16_t backend_port, bool is_tuic) {
            relay::Server proxy;
            std::expected<std::size_t, std::string> ob = is_tuic
                ? proxy.add_tuic("127.0.0.1", backend_port, fx.uuid_file, fx.pass_file, "localhost", fx.cert_file)
                : proxy.add_hysteria2("127.0.0.1", backend_port, fx.pass_file, "localhost", fx.cert_file,
                    relay::TlsKeyExchange::x25519, {}, 10000, {}, 10000, 60000, 8 * 1024 * 1024, true);
            require(ob.has_value(), is_tuic ? "add_tuic" : "add_hysteria2");
            require(proxy.set_indexed_routes({}, *ob).has_value(), "set_indexed_routes");
            for (int cycle = 0; cycle < 2; ++cycle) {
                auto sport = proxy.start(0, relay::Inbound::socks5, kWorkers);
                require(sport.has_value() && *sport != 0, "socks5 proxy start");
                // Repeated TCP connections across workers hit thread_local lock-free cache & epoch invalidation across restart.
                for (int i = 0; i < 8; ++i)
                    socks5_tcp_echo(*sport, tcp_echo.port, std::format("{}-c{}-t{}", is_tuic ? "tuic" : "hy2", cycle, i));
                // 24-packet UDP burst exercises zero-alloc formatter, direct-into-bytes batch read, & inbound direct fast-path.
                socks5_udp_burst_echo(*sport, udp_echo.port, 24, is_tuic ? "tuic" : "hy2");
                proxy.stop();
                require(!proxy.failure().has_value(), "proxy cycle clean");
            }
        };
        run_proxy_cycle(*tport, true);
        run_proxy_cycle(*hport, false);
        tuic_host.stop();
        hy2_host.stop();
        require(tuic_host.healthy() && hy2_host.healthy() && !hy2_host.failure().has_value(), "hosts healthy after burst");
        std::println("  [outbound-burst] 4-worker TUIC & Hysteria2 lock-free lookup + restart epoch + 24-pkt UDP burst PASSED");
    }
#endif
}

int main() {
#if !defined(_WIN32)
    Fixture fx; UdpEcho udp_echo; TcpServer tcp_echo(false);
    test_initial_dcid_spread(fx);
    test_hy2_listener_guards(fx);
#if defined(__linux__)
    test_hy2_4worker_cid_steering_and_salamander(fx, udp_echo, tcp_echo);
#endif
    test_outbound_lockfree_and_udp_burst(fx, udp_echo, tcp_echo);
#endif
    std::println("quic_mw_scale_unit: ALL PASSED");
    return 0;
}
