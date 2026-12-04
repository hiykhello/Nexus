// Round-2 Pass B2 regression tests for:
// H-4 (UdpBorrowedOwners retention + attach_listener_dns_owner lifetime safety),
// M-12 (exclude synthetic loopback DNS placeholders from policy metadata + honor dns_disabled in TUN UDP).
#pragma once

namespace f3_reload_r2_b2_detail {
    template<class CheckFn>
    inline auto run_f3_reload_r2_b2_tests(CheckFn&& check) -> void {
        // 1) H-4a: attach_listener_dns_owner keeps SharedDnsGeneration alive until Server releases its Reader!
        {
            auto srv = relay::Server::create();
            check(srv.has_value(), "H-4a create relay server");
            if (srv) {
                auto dns_gen = std::make_shared<relay::SharedDnsGeneration>(1, 1, 0);
                check((*srv)->bind_shared_dns(*dns_gen, 0, 0).has_value(), "H-4a bind shared dns");
                dns_gen->seal();
                std::weak_ptr<relay::SharedDnsGeneration> weak_dns = dns_gen;
                std::shared_ptr<relay::Server> shared_srv(std::move(*srv));
                cli::run_detail::attach_listener_dns_owner(shared_srv, std::move(dns_gen));
                check(!weak_dns.expired(), "H-4a SharedDnsGeneration stays alive while Server holds Reader");
                shared_srv.reset();
                check(weak_dns.expired(), "H-4a SharedDnsGeneration released cleanly after Server destroyed");
            }
        }

        // 2) H-4b: UdpBorrowedOwners attached BEFORE start retains shared_io, dns_generation, and servers!
        {
            auto sio = relay::make_shared_io_context();
            check(sio.has_value(), "H-4b create shared io_context");
            if (sio) {
                auto shared_io = std::shared_ptr<corosio::io_context>(std::move(*sio));
                auto dns_gen = std::make_shared<relay::SharedDnsGeneration>(2, 2, 0);
                auto srv = relay::Server::create_shared(*shared_io);
                check(srv.has_value(), "H-4b create shared server");
                if (srv) {
                    check((*srv)->bind_shared_dns(*dns_gen, 0, 0).has_value(), "H-4b bind server dns");
                    config::InboundConfig in_cfg{};
                    in_cfg.type = config::Inbound::socks5;
                    in_cfg.port = 0;
                    std::vector<cli::run_detail::Listener> listeners;
                    listeners.push_back(cli::run_detail::make_listener(std::move(*srv), in_cfg));
                    cli::run_detail::attach_listener_dns_owner(listeners[0].server, dns_gen);
                    auto owners = cli::run_detail::make_udp_borrowed_owners(shared_io, dns_gen, listeners);
                    std::weak_ptr<corosio::io_context> weak_io = shared_io;
                    std::weak_ptr<relay::SharedDnsGeneration> weak_dns = dns_gen;
                    std::weak_ptr<relay::Server> weak_srv = listeners[0].server;

                    auto udp = std::make_shared<cli::ShadowsocksUdpRuntime>();
                    udp->attach_borrowed_owners(std::move(owners));
                    shared_io.reset();
                    dns_gen.reset();
                    listeners.clear();
                    check(!weak_io.expired() && !weak_dns.expired() && !weak_srv.expired(),
                          "H-4b UdpBorrowedOwners retains shared_io, dns_generation, and servers after caller drops them");
                    (void)udp->stop();
                    udp.reset();
                    check(weak_io.expired() && weak_dns.expired() && weak_srv.expired(),
                          "H-4b UdpBorrowedOwners releases all borrowed owners in safe order after stop/destroy");
                }
            }
        }

        // 3) M-12a: StackDnsContextScratch skips synthetic_placeholder (127.0.0.1:53) while retaining real upstreams!
        {
            relay::DnsRouting rt{};
            relay::DnsServer synth{};
            synth.name = "ts-dns";
            synth.address = {127, 0, 0, 1};
            synth.port = 53;
            synth.synthetic_placeholder = true;
            rt.servers.push_back(synth);

            relay::DnsServer real_srv{};
            real_srv.name = "quad9";
            real_srv.address = {9, 9, 9, 9};
            real_srv.port = 53;
            real_srv.synthetic_placeholder = false;
            rt.servers.push_back(real_srv);

            relay::StackDnsContextScratch scratch;
            policy::DnsContext dns_ctx{};
            scratch.populate(dns_ctx, rt, nullptr);
            bool saw_loopback = false, saw_quad9 = false;
            if (dns_ctx.dns_server_addresses) {
                for (auto const& item : *dns_ctx.dns_server_addresses) {
                    if (item.address.size == 4 && item.address.bytes[0] == 127 && item.address.bytes[3] == 1) saw_loopback = true;
                    if (item.address.size == 4 && item.address.bytes[0] == 9 && item.address.bytes[3] == 9) saw_quad9 = true;
                }
            }
            check(!saw_loopback && saw_quad9,
                  "M-12a StackDnsContextScratch excludes synthetic loopback placeholder and retains real server");
        }

        // 4) M-12b: build_relay_dns_routing marks endpoint DNS servers as synthetic_placeholder so 127.0.0.1 never leaks!
        {
            auto cfg = config::parse_kdl(R"kdl(
                schema-version 1
                role "client"
                dns {
                    servers {
                        tailscale "ts-dns" endpoint="ts0"
                        udp "real-dns" host="8.8.8.8" port=53
                    }
                    final "real-dns"
                }
                inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none" } }
                outbounds { outbound "direct" type="direct" }
                endpoints { tailscale "ts0" { hostname "m12-node" } }
                routing { final "direct" }
            )kdl");
            check(cfg.has_value(), "M-12b parse config");
            if (cfg) {
                auto dns_rt = cli::build_relay_dns_routing(*cfg->dns, {});
                check(dns_rt.servers.size() == 2 && dns_rt.servers[0].synthetic_placeholder &&
                      !dns_rt.servers[1].synthetic_placeholder,
                      "M-12b endpoint DNS transport marked synthetic_placeholder=true, real UDP=false");
                relay::StackDnsContextScratch scratch;
                policy::DnsContext dns_ctx{};
                scratch.populate(dns_ctx, dns_rt, nullptr);
                bool has_loopback = dns_ctx.dns_server_addresses && std::ranges::any_of(*dns_ctx.dns_server_addresses, [](auto const& item) {
                    return item.address.size == 4 && item.address.bytes[0] == 127 && item.address.bytes[3] == 1;
                });
                bool has_8888 = dns_ctx.dns_server_addresses && std::ranges::any_of(*dns_ctx.dns_server_addresses, [](auto const& item) {
                    return item.address.size == 4 && item.address.bytes[0] == 8 && item.address.bytes[3] == 8;
                });
                check(!has_loopback && has_8888, "M-12b build_relay_dns_routing hides 127.0.0.1 placeholder from dns_server_addresses");
            }
        }

        // 5) R3 H-1: Unarmed RetiredTcpGeneration destructor leaves finalized UDP & VPN DNS generation untouched; armed retires them!
        {
            constexpr std::uint64_t kUnarmedGen = 91001;
            constexpr std::uint64_t kArmedGen = 91002;
            (void)relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "h1-unarmed", {"10.11.0.53:53"}, {}, false, kUnarmedGen);
            (void)relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "h1-armed", {"10.12.0.53:53"}, {}, false, kArmedGen);
            bool unarmed_finalized = false;
            {
                cli::run_detail::RetiredTcpGeneration ret{};
                check(!ret.armed, "R3 H-1 RetiredTcpGeneration defaults to armed=false");
                ret.vpn_dns_generation = kUnarmedGen;
                ret.finalize_udp = [&] { unarmed_finalized = true; return true; };
            }
            check(!unarmed_finalized && cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "h1-unarmed", kUnarmedGen).has_value(),
                  "R3 H-1 unarmed RetiredTcpGeneration destructor preserves UDP & VPN DNS snapshot");
            bool armed_finalized = false;
            {
                cli::run_detail::RetiredTcpGeneration ret{};
                ret.armed = true;
                ret.vpn_dns_generation = kArmedGen;
                ret.finalize_udp = [&] { armed_finalized = true; return true; };
            }
            check(armed_finalized && !cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "h1-armed", kArmedGen).has_value(),
                  "R3 H-1 armed RetiredTcpGeneration destructor finalizes UDP & retires VPN DNS snapshot");
            cli::retire_vpn_dns_generation(kUnarmedGen);
        }

        // 6) R3 H-2: prepare_dns_transport_snapshot rebuilds whenever SharedOutboundsHandle or config_generation changes!
        {
            auto cfg = config::parse_kdl(R"kdl(
                schema-version 1
                role "client"
                dns { servers { direct "d" } final "d" }
                inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none" } }
                outbounds { outbound "direct" type="direct" }
                routing { final "direct" }
            )kdl");
            check(cfg.has_value(), "R3 H-2 parse config");
            if (cfg) {
                auto ob1 = cli::build_shared_outbounds(*cfg, {}, nullptr, 101);
                auto ob2 = cli::build_shared_outbounds(*cfg, {}, nullptr, 102);
                check(ob1 && ob2 && cli::outbounds_config_generation(*ob1) == 101 && cli::outbounds_config_generation(*ob2) == 102,
                      "R3 H-2 outbounds_config_generation tracks SharedOutbounds instance");
                if (ob1 && ob2) {
                    auto s1 = cli::prepare_dns_transport_snapshot(*cfg, 1, {}, false, *ob1, 101);
                    check(s1.has_value() && *s1 != nullptr, "R3 H-2 initial DNS transport snapshot");
                    if (s1 && *s1) {
                        auto s_same = cli::prepare_dns_transport_snapshot(*cfg, 2, *s1, false, *ob1, 101);
                        check(s_same && *s_same == *s1, "R3 H-2 matching SharedOutbounds & config_generation reuses snapshot");
                        auto s_new_ob = cli::prepare_dns_transport_snapshot(*cfg, 3, *s1, false, *ob2, 102);
                        check(s_new_ob && *s_new_ob && *s_new_ob != *s1,
                              "R3 H-2 new SharedOutbounds/config_generation forces DNS transport rebuild");
                    }
                }
            }
        }
    }
}
