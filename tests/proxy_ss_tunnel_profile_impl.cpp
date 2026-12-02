module;
#include <boost/capy/ex/run_async.hpp>
module relay;
import std;
import proxy.v4;
import capy;
import corosio;
import net.datagram_frame;
import platform.wall_clock;
import shadowsocks.udp_packet;
extern "C" bool nexus_test_tunnel_profile_is_alive();
namespace {
    auto test_native_ss_udp_full_session_error() -> int {
        using namespace relay;
        corosio::io_context context;
        corosio::udp_socket srv(context);
        if (srv.open() || srv.bind(corosio::endpoint(corosio::ipv4_address::loopback(), 0))) return 10;
        auto const port = srv.local_endpoint().port();

        std::array<std::uint8_t, 16> key{};
        for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i + 1);

        auto factory = make_shadowsocks_factory("127.0.0.1", port, key, {}, false, 5000, {}, false, {},
            ShadowsocksCipher::aes, true);
        if (!factory) return 16;

        int srv_err = 0, cli_err = 0;
        bool srv_done = false, cli_done = false;
        auto server_task = [&]() -> capy::task<> {
            std::array<std::uint8_t, 2048> rx{};
            corosio::endpoint peer;
            auto dl = Clock::now() + std::chrono::seconds(2);
            auto [ec, n] = co_await corosio::timeout(srv.recv_from(capy::mutable_buffer(rx.data(), rx.size()), peer), dl);
            if (ec || n == 0) { srv_err = 13; co_return; }
            auto now_s = static_cast<std::uint64_t>(std::max<std::int64_t>(0, platform::calibrated_wall_seconds()));
            auto req = shadowsocks::decode_udp_packet(key, shadowsocks::UdpDirection::client, std::span(rx).first(n), now_s);
            if (!req) { srv_err = 14; co_return; }
            for (std::uint8_t s = 1; s <= 9; ++s) {
                shadowsocks::UdpPacket rep{{s, 0xaa, 0, 0, 0, 0, 0, 0}, 0, now_s, req->session_id, req->address, {s}};
                auto wire = shadowsocks::encode_udp_packet(key, shadowsocks::UdpDirection::server, rep, {});
                if (!wire) { srv_err = 15; co_return; }
                auto [sec, sent] = co_await srv.send_to(capy::const_buffer(wire->data(), wire->size()), peer);
                if (sec || sent != wire->size()) { srv_err = 15; co_return; }
            }
            srv.close();
        };
        auto client_task = [&]() -> capy::task<> {
            Session session(context);
            session.tunnel = (*factory)(session, context);
            if (!session.tunnel) { cli_err = 18; co_return; }
            auto res = co_await session.tunnel->connect_packets(net::ProxyAddress{}, Clock::now() + std::chrono::seconds(2));
            if (res != TunnelConnectResult::connected) { cli_err = 19; co_return; }
            net::ProxyAddress dst{.family = net::ProxyAddressFamily::ipv4, .bytes = {198, 51, 100, 1}, .length = 4, .port = 53};
            std::array<std::uint8_t, 2> payload{'h', 'i'};
            auto framed = net::encode_datagram(net::DatagramFraming{net::AddressWire::socks}, dst, payload);
            if (!framed || !co_await session.tunnel->send(*framed)) { cli_err = 20; co_return; }
            std::array<std::uint8_t, 256> buf{};
            for (int i = 0; i < 8; ++i) {
                auto got = co_await session.tunnel->read(buf);
                if (!got || !*got) { cli_err = 21; co_return; }
            }
            // 9th distinct server session ID exceeds capacity (8) -> must fail immediately instead of hanging.
            auto ninth = co_await session.tunnel->read(buf);
            if (ninth.has_value()) { cli_err = 22; co_return; }
            session.close();
        };
        capy::run_async(context.get_executor(), [&] { srv_done = true; }, [&](std::exception_ptr) { srv_err = 12; srv_done = true; })(server_task());
        capy::run_async(context.get_executor(), [&] { cli_done = true; }, [&](std::exception_ptr) { cli_err = 17; cli_done = true; })(client_task());
        context.run_for(std::chrono::seconds(3));
        srv.close();
        if (!srv_done || !cli_done) return 23;
        if (srv_err != 0) return srv_err;
        return cli_err;
    }
}
extern "C" int nexus_test_ss_tunnel_profile() {
    if (int rc = test_native_ss_udp_full_session_error(); rc != 0) return rc;
    using namespace relay;
    corosio::io_context context;
    {
        auto factories=std::make_shared<std::vector<TunnelFactory>>();
        std::array<std::uint8_t,16> key{};
        {
            auto factory=make_shadowsocks_factory("127.0.0.1",12345,key,{},false,5000,{},false,{},ShadowsocksCipher::aes,false);
            if (!factory) return 1;
            factories->push_back(std::move(*factory));
        }
        {
            Session session(context);
            session.tunnel_factories=factories.get();
            session.tunnel=(*session.tunnel_factories)[0](session,context);
            if (!session.tunnel || !nexus_test_tunnel_profile_is_alive()) return 2;
        }
        factories.reset();
    }
    return 0;
}
