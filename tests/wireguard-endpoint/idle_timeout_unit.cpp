// Regression tests for R2B1-L11: WireGuard idle_timeout_s > 65535 (65536..86400) never wraps uint16_t to 0.
#include <boost/capy/buffers.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/udp_socket.hpp>

import std;
import capy;
import config;
import corosio;
import crypto;
import relay;
import rules;
import wireguard;
import wireguard.crypto;
import wireguard.endpoint;
import wireguard.multi_peer_outbound;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }

    auto b64_encode_32(std::array<std::uint8_t, 32> const& raw) -> std::string {
        static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(44);
        for (std::size_t i = 0; i < raw.size(); i += 3) {
            std::uint32_t v = std::uint32_t(raw[i]) << 16;
            if (i + 1 < raw.size()) v |= std::uint32_t(raw[i + 1]) << 8;
            if (i + 2 < raw.size()) v |= std::uint32_t(raw[i + 2]);
            out.push_back(kTab[(v >> 18) & 63]);
            out.push_back(kTab[(v >> 12) & 63]);
            out.push_back(i + 1 < raw.size() ? kTab[(v >> 6) & 63] : '=');
            out.push_back(i + 2 < raw.size() ? kTab[v & 63] : '=');
        }
        return out;
    }

    auto test_multi_peer_idle_timeout_bounds() -> void {
        wireguard::Key local_priv{}, peer_priv{};
        for (std::size_t i = 0; i < 32; ++i) {
            local_priv[i] = static_cast<std::uint8_t>(1 + i);
            peer_priv[i] = static_cast<std::uint8_t>(41 + i);
        }
        auto peer_key = crypto::X25519Private::from_bytes(peer_priv);
        require(peer_key.has_value(), "peer X25519 key");
        auto peer_pub = peer_key->public_key();
        require(peer_pub.has_value(), "peer X25519 public key");

        auto mp = wireguard::MultiPeerOutbound::create(local_priv);
        require(mp.has_value(), "MultiPeerOutbound::create");
        auto const now = std::chrono::steady_clock::now();

        auto make_spec = [&](std::uint8_t last_octet, std::chrono::seconds idle) {
            wireguard::OutboundPeerSpec spec{};
            spec.peer_public = *peer_pub;
            spec.endpoint = {4, {127, 0, 0, 1}, 51820};
            wireguard::AllowedPrefix pfx{};
            pfx.family = 4; pfx.bits = 32; pfx.address[0] = 10; pfx.address[3] = last_octet;
            spec.allowed_ips = {pfx};
            spec.on_demand = true;
            spec.idle_timeout = idle;
            return spec;
        };

        // 0s on-demand must fail (this is what uint16_t(65536) used to wrap to).
        auto bad = (*mp)->add_peer(make_spec(1, 0s), now);
        require(!bad.has_value() && bad.error() == wireguard::MultiPeerError::configuration,
                "on-demand 0s rejected");

        // 65536s and 86400s must succeed cleanly.
        auto ok65536 = (*mp)->add_peer(make_spec(2, std::chrono::seconds(65536)), now);
        require(ok65536.has_value(), "on-demand 65536s accepted");
        require((*mp)->remove_peer(*ok65536).has_value(), "remove_peer");
        auto ok86400 = (*mp)->add_peer(make_spec(3, std::chrono::seconds(86400)), now);
        require(ok86400.has_value(), "on-demand 86400s accepted");
    }

    auto test_wireguard_outbound_idle_timeout_65536() -> void {
        // End-to-end: Server::add_wireguard with on_demand=true and idle_timeout_s=65536 must NOT
        // wrap uint16_t to 0; dialing must construct MultiPeerOutbound::add_peer() and emit WG handshake UDP.
        auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        auto tmp = std::filesystem::temp_directory_path() / std::format("nexus-wg-idle-{}", stamp);
        std::filesystem::create_directories(tmp);
        struct DirGuard { std::filesystem::path p; ~DirGuard() { std::error_code ec; std::filesystem::remove_all(p, ec); } } guard{tmp};

        wireguard::Key local_priv{}, peer_priv{};
        for (std::size_t i = 0; i < 32; ++i) {
            local_priv[i] = static_cast<std::uint8_t>(11 + i);
            peer_priv[i] = static_cast<std::uint8_t>(71 + i);
        }
        auto peer_pub = crypto::X25519Private::from_bytes(peer_priv)->public_key();
        require(peer_pub.has_value(), "peer public key");
        auto priv_path = tmp / "priv.key";
        auto pub_path = tmp / "peer.pub";
        { std::ofstream f(priv_path); f << b64_encode_32(local_priv) << '\n'; }
        { std::ofstream f(pub_path); f << b64_encode_32(*peer_pub) << '\n'; }
        std::filesystem::permissions(priv_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);

        // Bind a loopback UDP receiver to observe the WireGuard Type-1 handshake initiation (148 bytes).
        io::io_context sink_ctx;
        io::udp_socket sink(sink_ctx);
        require(!sink.open(io::family::v4) && !sink.bind({io::ipv4_address::loopback(), 0}), "bind wg sink");
        auto const wg_port = sink.local_endpoint().port();

        config::WireGuardEndpoint cfg{};
        cfg.host = "127.0.0.1";
        cfg.port = wg_port;
        cfg.private_key_file = priv_path.string();
        cfg.peer_public_key_file = pub_path.string();
        cfg.has_v4 = true;
        cfg.local_v4 = {10, 99, 0, 2};
        cfg.connect_timeout_ms = 500;
        cfg.l3.on_demand = true;
        cfg.l3.idle_timeout_s = 65536;

        relay::Server server;
        // Out-of-range (> 86400) must be rejected.
        auto bad_cfg = cfg;
        bad_cfg.l3.idle_timeout_s = 86401;
        require(!server.add_wireguard(bad_cfg).has_value(), "idle_timeout_s > 86400 rejected");

        auto wg_idx = server.add_wireguard(cfg);
        require(wg_idx.has_value(), wg_idx ? "ok" : "add_wireguard(65536) failed: " + wg_idx.error());

        rules::ProgramRule route_rule;
        route_rule.action.kind = rules::ProgramActionKind::route;
        route_rule.action.outbound = *wg_idx;
        auto ordered = server.set_ordered_tcp(std::array{route_rule}, *wg_idx, 500, false);
        require(ordered.has_value(), "set_ordered_tcp -> wireguard");

        auto proxy_port = server.start(0, relay::Inbound::socks5, 1);
        require(proxy_port.has_value() && *proxy_port != 0, "socks5 server start");

        std::atomic_bool stop_server{false};
        std::jthread server_thread([&] {
            while (!stop_server.load(std::memory_order_acquire)) server.poll(10ms);
            server.stop();
        });

        bool saw_handshake = false;
        std::jthread sink_thread([&] {
            auto rx = [](io::udp_socket& s, bool& seen) -> capy::task<> {
                std::array<std::uint8_t, 256> buf{};
                io::endpoint from{};
                auto [ec, n] = co_await s.recv_from(capy::mutable_buffer(buf.data(), buf.size()), from);
                if (!ec && n == 148 && buf[0] == 1) seen = true;
            };
            capy::run_async(sink_ctx.get_executor())(rx(sink, saw_handshake));
            (void)sink_ctx.run_for(1500ms);
        });

        io::io_context cctx;
        auto client = [](io::io_context& ctx, std::uint16_t port) -> capy::task<> {
            io::tcp_socket s(ctx);
            if (auto [ce] = co_await s.connect({io::ipv4_address::loopback(), port}); !ce) {
                std::array<std::uint8_t, 3> g{5, 1, 0};
                std::array<std::uint8_t, 2> gr{};
                std::array<std::uint8_t, 10> req{5, 1, 0, 1, 10, 99, 0, 1, 0, 80};
                std::array<std::uint8_t, 10> rep{};
                (void)co_await s.write_some(capy::const_buffer(g.data(), g.size()));
                (void)co_await s.read_some(capy::mutable_buffer(gr.data(), gr.size()));
                (void)co_await s.write_some(capy::const_buffer(req.data(), req.size()));
                (void)co_await s.read_some(capy::mutable_buffer(rep.data(), rep.size()));
            }
            s.close();
        };
        capy::run_async(cctx.get_executor())(client(cctx, *proxy_port));
        (void)cctx.run_for(1500ms);

        stop_server.store(true, std::memory_order_release);
        server_thread.join();
        sink_ctx.stop();
        sink_thread.join();
        require(saw_handshake, "WireGuard on-demand with idle_timeout_s=65536 emitted handshake without uint16 wraparound");
    }
}

auto main() -> int {
    test_multi_peer_idle_timeout_bounds();
    test_wireguard_outbound_idle_timeout_65536();
    std::println("idle_timeout_unit: ALL PASSED");
    return 0;
}
