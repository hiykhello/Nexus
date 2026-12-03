// Wave 4B-2 end-to-end loopback test:
// 1) Tailscale zero-pin auto-bootstrap (dynamic DNS control_address, HTTPS GET /key?v=148,
//    TS2021 Noise + H2 /machine/register & /machine/map, dynamic DERPMap + zero-pin TLS DERP, port 0).
// 2) Multiple inline tailscale endpoints ("ts-a", "ts-b") with isolated DNS & CertCoordinator.
// 3) Live dns type "tailscale" (MagicDNS A/AAAA, search-domain, split-DNS, default resolvers)
//    + "openvpn" / "openconnect" DNS hook + collect_active_dns_context.
// 4) Live certificate-provider "tailscale" + TS2021 /machine/set-dns DNS-01 + AtomicServerCredential.
#include <boost/capy/buffers.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
#include <boost/corosio/udp_socket.hpp>
import std;
import capy;
import corosio;
import config;
import crypto;
import dns.input_budget;
import dns.message;
import encoding.base64;
import http2.client_types;
import http2.headers;
import http2.server_streams;
import logging;
import logging.cli;
import memory.budget;
import platform.ip_address;
import relay;
import rules;
import tailscale.box;
import tailscale.control;
import tailscale.control_key_fetch;
import tailscale.derp;
import tailscale.derp_messages;
import tls.byte_stream;
import tls.corosio_application;
import tls.corosio_server_handshake;
import tls.server_credential;
import tls.server_handshake_io;
import cli.dns_endpoint_transports;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_services;
import cli.tailscale_outbound;
import cli.tailscale_registry;

namespace {
    namespace io = ::corosio;
    namespace noise = tailscale::control;
    namespace derp = tailscale::derp;
    using Clock = std::chrono::steady_clock;

    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL [tailscale-zero-pin-loopback]: " << msg << '\n';
            std::exit(1);
        }
    }

#include "tailscale_zero_pin_mock_servers.hpp"
    struct DnsTestReply {
        std::uint16_t rcode = 0;
        std::vector<std::vector<std::uint8_t>> answers;
    };

    auto run_dns_query(cli::DnsProtection const& prot, std::string_view qname, std::uint16_t qtype = 1)
        -> std::optional<DnsTestReply> {
        io::io_context ctx;
        dns::QueryMessage qmsg{0x1234, 0x0100, dns::Question{std::string(qname), qtype, 1}, std::nullopt};
        dns::InputBudget budget(4096);
        std::optional<DnsTestReply> result;
        bool done = false;
        capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; ctx.stop(); },
            [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(
            [](io::io_context& c, cli::DnsProtection const& p, dns::QueryMessage const& q,
               dns::InputBudget& b, std::optional<DnsTestReply>& dst) -> capy::task<> {
                auto rep = co_await (*p)(c, io::endpoint{}, q, 0x1234,
                    Clock::now() + std::chrono::seconds(4), b, std::stop_token{});
                if (rep) {
                    DnsTestReply out{rep->rcode, {}};
                    for (auto const& rec : rep->records) {
                        if (rec.section == dns::Section::answer &&
                            rec.data_offset + rec.data_length <= rep->wire.size()) {
                            auto rdata = std::span(rep->wire).subspan(rec.data_offset, rec.data_length);
                            out.answers.emplace_back(rdata.begin(), rdata.end());
                        }
                    }
                    dst.emplace(std::move(out));
                }
            }(ctx, prot, qmsg, budget, result));
        while (!done) { ctx.restart(); ctx.run(); }
        return result;
    }
}

auto main() -> int {
    auto env = make_temp_env();
    auto cert_bytes = read_bytes(env.cert_file);
    auto key_bytes = read_bytes(env.key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert_bytes, key_bytes);
    crypto::cleanse(key_bytes);
    require(cred.has_value(), "load server credential");
    auto ctrl_priv = noise::ControlPrivate::generate();
    auto derp_priv = crypto::X25519Private::generate();
    require(ctrl_priv.has_value() && derp_priv.has_value(), "generate keys");

    MockDnsServer mock_dns;
    mock_dns.records["control.ts.test"] = {127, 0, 0, 1};
    mock_dns.records["localhost"] = {127, 0, 0, 1};
    mock_dns.records["app.corp.internal"] = {10, 88, 0, 42};
    mock_dns.records["global.example.test"] = {198, 51, 100, 77};
    mock_dns.records["svc.vpn.corp"] = {10, 77, 0, 9};
    mock_dns.records["api.oc.corp"] = {10, 66, 0, 8};
    mock_dns.start();

    MockTailscaleServers ts_srv(std::move(*cred), std::move(*ctrl_priv), std::move(*derp_priv), mock_dns.port);
    ts_srv.start();

    // Parse ONE KDL config with TWO inline zero-pin Tailscale endpoints (ts-a, ts-b),
    // tailscale/openvpn/openconnect DNS servers, and tailscale certificate-provider!
    auto kdl = std::format(R"kdl(
        schema-version 1
        role "client"
        certificate-providers {{
            tailscale "ts-cert" endpoint="ts-a"
        }}
        dns {{
            servers {{
                udp "local-dns" host="127.0.0.1" port={}
                tailscale "ts-dns-a" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true
                tailscale "ts-dns-b" endpoint="ts-b" accept-default-resolvers=#false accept-search-domain=#true
            }}
            final "ts-dns-a"
        }}
        inbounds {{
            inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}
        }}
        outbounds {{
            outbound "direct" type="direct"
        }}
        routing {{
            final "direct"
        }}
        endpoints {{
            tailscale "ts-a" {{
                control-url "https://control.ts.test:{}"
                ca-file "{}"
                auth-key-file "{}"
                state-dir "{}"
                hostname "ts-a"
                ephemeral #true
                bootstrap-resolver "local-dns"
            }}
            tailscale "ts-b" {{
                control-url "https://control.ts.test:{}"
                ca-file "{}"
                auth-key-file "{}"
                state-dir "{}"
                hostname "ts-b"
                ephemeral #true
                bootstrap-resolver "local-dns"
            }}
        }}
    )kdl", mock_dns.port, ts_srv.ctrl_port, env.cert_file, env.auth_file, env.state_a,
           ts_srv.ctrl_port, env.cert_file, env.auth_file, env.state_b);

    auto cfg = config::parse_kdl(kdl);
    require(cfg.has_value(), cfg ? "" : cfg.error());
    require(cfg->endpoints.size() == 2 && cfg->certificate_providers.size() == 1, "parsed 2 tailscale endpoints + 1 cert provider");

    auto dns_transports = cli::prepare_dns_transports(*cfg);
    require(dns_transports.has_value() && dns_transports->size() == 3,
            dns_transports ? "expected 3 DNS transports" : dns_transports.error());

    auto server = relay::Server::create_routing_only();
    require(server.has_value(), "create routing server");
    auto out_ok = cli::configure_outbounds(**server, *cfg, *dns_transports);
    require(out_ok.has_value(), out_ok ? "" : out_ok.error());

    // Wait for BOTH zero-pin endpoints to discover /key, complete TS2021 MapResponse, and zero-pin TLS DERP handshake!
    {
        std::unique_lock lk(ts_srv.mu);
        bool ready = ts_srv.cv.wait_for(lk, std::chrono::seconds(10), [&] {
            auto a = cli::tailscale_endpoint::EndpointRegistry::instance().find("ts-a");
            auto b = cli::tailscale_endpoint::EndpointRegistry::instance().find("ts-b");
            return ts_srv.key_fetches.load() >= 2 && ts_srv.map_sent.load() >= 2 &&
                   ts_srv.derp_handshakes.load() >= 2 && a && b &&
                   a->control_key_discovered() && b->control_key_discovered() &&
                   a->home_derp() == 901 && b->home_derp() == 901 &&
                   a->dns_engine() && a->dns_engine()->ready() &&
                   b->dns_engine() && b->dns_engine()->ready();
        });
        require(ready, "both zero-pin Tailscale endpoints bootstrapped control + DERP + DNS");
    }

    // Verify independent multi-endpoint MagicDNS, search-domain, split-DNS, and default-resolver forwarding!
    auto rep_a = run_dns_query((*dns_transports)[1], "peer-a.tailnet-a.ts.net", 1);
    require(rep_a && rep_a->rcode == 0 && rep_a->answers.size() == 1 && rep_a->answers[0].size() == 4 &&
            rep_a->answers[0][0] == 100 && rep_a->answers[0][2] == 10 && rep_a->answers[0][3] == 2,
            "ts-a MagicDNS A record 100.64.10.2");

    auto rep_a6 = run_dns_query((*dns_transports)[1], "peer-a.tailnet-a.ts.net", 28);
    require(rep_a6 && rep_a6->rcode == 0 && rep_a6->answers.size() == 1 && rep_a6->answers[0].size() == 16 &&
            rep_a6->answers[0][15] == 2, "ts-a MagicDNS AAAA record");

    auto rep_short = run_dns_query((*dns_transports)[1], "peer-a", 1);
    require(rep_short && rep_short->rcode == 0 && rep_short->answers.size() == 1 &&
            rep_short->answers[0][2] == 10 && rep_short->answers[0][3] == 2,
            "ts-a short-name search-domain resolution");

    auto rep_b = run_dns_query((*dns_transports)[2], "peer-b.tailnet-b.ts.net", 1);
    require(rep_b && rep_b->rcode == 0 && rep_b->answers.size() == 1 &&
            rep_b->answers[0][2] == 20 && rep_b->answers[0][3] == 2,
            "ts-b isolated MagicDNS A record 100.64.20.2");

    auto rep_split = run_dns_query((*dns_transports)[1], "app.corp.internal", 1);
    require(rep_split && rep_split->rcode == 0 && rep_split->answers.size() == 1 &&
            rep_split->answers[0][1] == 88 && rep_split->answers[0][3] == 42,
            "ts-a split-DNS forwarding to mock UDP DNS");

    auto rep_def = run_dns_query((*dns_transports)[1], "global.example.test", 1);
    require(rep_def && rep_def->rcode == 0 && rep_def->answers.size() == 1 &&
            rep_def->answers[0][0] == 198 && rep_def->answers[0][3] == 77,
            "ts-a accept-default-resolvers forwarding");

    // Verify VPN (openvpn + openconnect) DNS runtime hook & search-domain expansion via parsed KDL!
    auto vpn_kdl = std::format(R"kdl(
        schema-version 1
        role "client"
        dns {{
            servers {{
                tailscale "ts-dns-a" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true
                openvpn "ovpn-dns" endpoint="ovpn-1" accept-search-domain=#true
                openconnect "oc-dns" endpoint="oc-1" accept-search-domain=#true
            }}
            final "ts-dns-a"
        }}
        inbounds {{
            inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}
        }}
        outbounds {{ outbound "direct" type="direct"; }}
        routing {{ final "direct"; }}
        endpoints {{
            tailscale "ts-a" {{ hostname "ts-a"; ephemeral #true; }}
            openvpn-client "ovpn-1" {{
                server host="127.0.0.1" port=1194
                transport "udp"
                tls {{ server-name "localhost"; ca-file "{}"; }}
            }}
            openconnect "oc-1" {{
                server host="127.0.0.1" port=443
                tls {{ server-name "localhost"; ca-file "{}"; client-cert-file "{}"; client-key-file "{}"; }}
            }}
        }}
    )kdl", env.cert_file, env.cert_file, env.cert_file, env.key_file);
    auto vpn_cfg = config::parse_kdl(vpn_kdl);
    require(vpn_cfg.has_value(), vpn_cfg ? "" : vpn_cfg.error());
    auto vpn_transports = cli::prepare_dns_transports(*vpn_cfg);
    require(vpn_transports.has_value() && vpn_transports->size() == 3,
            vpn_transports ? "expected 3 VPN/TS DNS transports" : vpn_transports.error());

    auto loopback_ip = *platform::parse_ip_address("127.0.0.1");
    cli::register_vpn_dns_lookup([port = mock_dns.port, loopback_ip](config::DnsServerKind kind, std::string_view tag)
        -> std::optional<cli::VpnDnsSnapshotData> {
        if (kind == config::DnsServerKind::openvpn && tag == "ovpn-1")
            return cli::VpnDnsSnapshotData{{{loopback_ip, port}}, {"vpn.corp"}};
        if (kind == config::DnsServerKind::openconnect && tag == "oc-1")
            return cli::VpnDnsSnapshotData{{{loopback_ip, port}}, {"oc.corp"}};
        return std::nullopt;
    });
    auto rep_ovpn = run_dns_query((*vpn_transports)[1], "svc", 1);
    require(rep_ovpn && rep_ovpn->rcode == 0 && rep_ovpn->answers.size() == 1 &&
            rep_ovpn->answers[0][1] == 77 && rep_ovpn->answers[0][3] == 9,
            "openvpn DNS hook search-domain resolution");
    auto rep_oc = run_dns_query((*vpn_transports)[2], "api", 1);
    require(rep_oc && rep_oc->rcode == 0 && rep_oc->answers.size() == 1 &&
            rep_oc->answers[0][1] == 66 && rep_oc->answers[0][3] == 8,
            "openconnect DNS hook search-domain resolution");

    auto active_ctx = cli::collect_active_dns_context(*vpn_cfg->dns);
    auto has_domain = [&](std::string_view d) {
        return std::ranges::any_of(active_ctx.search_domains, [&](auto const& s) { return s.domain == d; });
    };
    auto has_loopback = std::ranges::any_of(active_ctx.server_addresses, [](auto const& a) {
        return a.address.size == 4 && a.address.bytes[0] == 127 && a.address.bytes[3] == 1;
    });
    require(has_domain("tailnet-a.ts.net") && has_domain("vpn.corp") && has_domain("oc.corp") && has_loopback,
            "collect_active_dns_context aggregates tailscale + openvpn + openconnect metadata");
    cli::clear_vpn_dns_lookup();

    // Verify Tailscale certificate-provider: live CertDomains + live /machine/set-dns + AtomicServerCredential!
    logging::Runtime logs;
    cli::CertificateProviderScope cert_scope;
    require(cert_scope.prepare(cfg->certificate_providers).has_value(), "prepare certificate-provider scope");
    auto resolved_cred = cli::resolve_certificate_provider("ts-cert");
    require(resolved_cred != nullptr, "resolve ts-cert credential");
    auto cert_handle = cli::init_tailscale_certificate_provider(cfg->certificate_providers[0], logs, resolved_cred);
    require(cert_handle.has_value(), cert_handle ? "" : cert_handle.error());
    auto domains = cli::tailscale_cert_provider_domains(*cert_handle);
    require(domains.size() == 1 && domains[0] == "node-a.tailnet-a.ts.net", "discovered CertDomains from MapResponse");

    std::promise<std::expected<void, std::string>> dns01_prom;
    auto dns01_fut = dns01_prom.get_future();
    cli::tailscale_cert_provider_set_dns01(*cert_handle, "node-a.tailnet-a.ts.net", "wave4b2-acme-txt",
        Clock::now() + std::chrono::seconds(8),
        [p = std::move(dns01_prom)](std::expected<void, std::string> r) mutable { p.set_value(std::move(r)); });
    auto dns01 = dns01_fut.get();
    require(dns01.has_value(), dns01 ? "" : dns01.error());
    require(ts_srv.set_dns_count.load() == 1, "mock control received POST /machine/set-dns");
    {
        std::lock_guard lk(ts_srv.mu);
        require(ts_srv.last_set_dns_body.contains("node-a.tailnet-a.ts.net") &&
                ts_srv.last_set_dns_body.contains("wave4b2-acme-txt"),
                "TS2021 /machine/set-dns JSON body verified");
    }

    auto now_epoch = static_cast<std::int64_t>(std::time(nullptr));
    auto installed = cli::tailscale_cert_provider_install_pem(*cert_handle, "node-a.tailnet-a.ts.net",
        env.cert_pem, env.key_pem, now_epoch - 60, now_epoch + 86400);
    require(installed.has_value() && cli::tailscale_cert_provider_generation(*cert_handle) == 1,
            installed ? "cert generation bumped" : installed.error());

    // Clean shutdown
    server->reset();
    ts_srv.stop();
    mock_dns.stop();
    std::cout << "tailscale-zero-pin-loopback-unit: PASS\n";
    return 0;
}
