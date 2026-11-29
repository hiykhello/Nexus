import std;
import capy;
import corosio;
import proxy.v4;
import config;
import cli.dns_transports;
import dns.corosio_query;
import dns.corosio_resolver;
import dns.input_budget;
import dns.local_config;
import dns.message;
import dns.message_program;
import dns.quic_query;
import dns.tls_query;
import tls.certificate_trust;
import tls.profiles;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }
}

int main() {
    // 1. System trust bundle fallback works with empty ca-file.
    auto trust = tls::load_system_trust_bundle();
    require(trust.has_value(), "system trust bundle");
    auto tls_profile = tls::ClientProfile::load("example.com", "");
    require(tls_profile.has_value(), "tls profile with system CA fallback");

    // 2. Config parsing for hosts, dhcp, mdns, DoH/DoT without ca-file, and detoured plain DNS.
    auto hosts_path = std::filesystem::temp_directory_path() / "nexus_batch166_hosts.txt";
    {
        std::ofstream out(hosts_path);
        out << "192.0.2.55 app.localtest app-alias.localtest\n";
        out << "2001:db8::55 v6.localtest\n";
    }
    std::string kdl = std::format(R"kdl(
schema-version 1
role "client"
inbounds {{
    inbound "socks" type="socks5" {{
        listen host="127.0.0.1" port=1080
        authentication "none"
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "proxy" type="socks5" {{
        server host="127.0.0.1" port=1081
        udp #true
    }}
}}
dns {{
    servers {{
        server "h" type="hosts" file="{}" {{
            entry host="inline.example" ip="198.51.100.7,2001:db8::7"
        }}
        server "d" type="dhcp" interface="eth0"
        server "m" type="mdns" interface="wlan0"
        server "doh" type="https" host="1.1.1.1" server-name="cloudflare-dns.com" path="/dns-query"
        server "plain-detour" type="udp" host="8.8.8.8" port=53 detour="proxy"
    }}
    final "h"
}}
routing {{
    final "proxy"
}}
)kdl", hosts_path.string());

    auto cfg = config::parse_kdl(kdl);
    require(cfg.has_value(), cfg ? "" : cfg.error());
    require(cfg->dns && cfg->dns->servers.size() == 5, "5 DNS servers parsed");
    require(cfg->dns->servers[0].kind == config::DnsServerKind::hosts, "hosts kind");
    require(cfg->dns->servers[1].kind == config::DnsServerKind::dhcp, "dhcp kind");
    require(cfg->dns->servers[2].kind == config::DnsServerKind::mdns, "mdns kind");
    require(cfg->dns->servers[3].upstream && cfg->dns->servers[3].upstream->tls && cfg->dns->servers[3].upstream->tls->ca_file.empty(), "empty ca_file");
    require(cfg->dns->servers[4].upstream && cfg->dns->servers[4].upstream->detour == std::optional<std::string>("proxy"), "detour proxy");

    // 3. Transport preparation + executing hosts queries (A, AAAA, NODATA, NXDOMAIN) + mDNS non-.local fast NXDOMAIN.
    auto transports = cli::prepare_dns_transports(*cfg);
    std::filesystem::remove(hosts_path);
    require(transports.has_value() && transports->size() == 5, transports ? "5 transports" : transports.error());
    require((*transports)[0] != nullptr && (*transports)[1] != nullptr && (*transports)[2] != nullptr, "extra transports prepared");

    corosio::io_context io;
    auto run_query = [&](std::size_t idx, std::string name, std::uint16_t type) {
        std::optional<std::expected<dns::Response, dns::detail::UdpError>> outcome;
        auto& qfn = *(*transports)[idx];
        auto task = [&]() -> capy::task<> {
            dns::QueryMessage msg{42, 0x0100, {name, type}, std::nullopt};
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            outcome = co_await qfn(io, corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 53),
                msg, 42, deadline, dns::default_upstream_receive_budget(), {});
        };
        capy::run_async(io.get_executor())(task());
        io.run();
        io.restart();
        require(outcome.has_value(), "query completed");
        return std::move(*outcome);
    };

    auto r1 = run_query(0, "inline.example", 1);
    require(r1.has_value() && r1->rcode == 0 && r1->records.size() == 1, "hosts inline A");
    auto r2 = run_query(0, "v6.localtest", 28);
    require(r2.has_value() && r2->rcode == 0 && r2->records.size() == 1, "hosts file AAAA");
    auto r3 = run_query(0, "app-alias.localtest", 28);
    require(r3.has_value() && r3->rcode == 0 && r3->records.empty(), "hosts NODATA");
    auto r4 = run_query(0, "missing.localtest", 1);
    require(r4.has_value() && r4->rcode == 3, "hosts NXDOMAIN");
    auto r5 = run_query(2, "example.com", 1);
    require(r5.has_value() && r5->rcode == 3, "mDNS non-.local fast NXDOMAIN");

    // 3. Batch 169: DoQ/DoT stop_quic_queries/stop_tls_queries complete pending queries < 500ms
    {
        auto quic_q = dns::make_quic_query("example.com", "", {});
        auto tls_q = dns::make_tls_query("example.com", "", {});
        require(quic_q.has_value() && tls_q.has_value(), "create DoQ & DoT query transports");
        corosio::io_context stop_io;
        bool q_done = false, t_done = false;
        auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        dns::QueryMessage msg{99, 0x0100, {"stop.test", 1}, std::nullopt};
        auto unreach = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 65432);
        std::stop_source ss;
        capy::run_async(stop_io.get_executor())([&]() -> capy::task<> {
            (void)co_await (*quic_q)(stop_io, unreach, msg, 99, dl, dns::default_upstream_receive_budget(), ss.get_token());
            q_done = true;
        }());
        capy::run_async(stop_io.get_executor())([&]() -> capy::task<> {
            (void)co_await (*tls_q)(stop_io, unreach, msg, 99, dl, dns::default_upstream_receive_budget(), ss.get_token());
            t_done = true;
        }());
        auto t0 = std::chrono::steady_clock::now();
        stop_io.run_for(std::chrono::milliseconds(25));
        dns::stop_quic_queries(stop_io);
        dns::stop_tls_queries(stop_io);
        ss.request_stop();
        stop_io.restart();
        stop_io.run_for(std::chrono::milliseconds(450));
        auto elapsed = std::chrono::steady_clock::now() - t0;
        require(q_done && t_done && elapsed < std::chrono::milliseconds(500), "DoQ & DoT abort cleanly under 500ms");
    }

    // 4. Batch 169: stop_system_local_snapshots + lazy restart
    {
        auto s1 = dns::system_local_snapshots().acquire();
        require(static_cast<bool>(s1), "initial local snapshot");
        dns::stop_system_local_snapshots();
        auto s2 = dns::system_local_snapshots().acquire();
        require(static_cast<bool>(s2), "local snapshot restarts cleanly after stop");
        dns::stop_system_local_snapshots();
    }

    // 5. DoT dead reused connection 2s liveness timeout + 1-shot retry & DNS exchange failure classification.
    {
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::canceled), "skip canceled warn");
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::policy_rejected), "skip policy_rejected warn");
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::policy_dropped), "skip policy_dropped warn");
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::no_data), "skip no_data warn");
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::name_not_found), "skip nxdomain warn");
        require(dns::should_warn_resolve_error(dns::detail::ResolveError::transport), "warn on transport");
        require(dns::should_warn_resolve_error(dns::detail::ResolveError::timeout), "warn on timeout");
        require(dns::describe_resolve_error(dns::detail::ResolveError::timeout) == "timeout", "describe timeout");

        struct FakeDotStream {
            bool blackhole_second = false;
            int sends = 0;
            bool canceled = false;
            capy::async_event wake;
            std::deque<std::uint8_t> rx;
            explicit FakeDotStream(bool bh) : blackhole_second(bh) {}
            auto start(std::chrono::steady_clock::time_point) -> capy::task<bool> { co_return true; }
            auto send(std::span<std::uint8_t const> bytes, std::chrono::steady_clock::time_point) -> capy::task<bool> {
                ++sends;
                if (blackhole_second && sends >= 2) co_return true; // blackhole reused connection
                if (bytes.size() < 4) co_return false;
                // Minimal valid DNS NOERROR response echoing query question with 0 answers.
                std::vector<std::uint8_t> resp(bytes.begin() + 2, bytes.end());
                resp[2] = 0x81; resp[3] = 0x80;
                rx.push_back(static_cast<std::uint8_t>(resp.size() >> 8));
                rx.push_back(static_cast<std::uint8_t>(resp.size()));
                rx.insert(rx.end(), resp.begin(), resp.end());
                wake.set();
                co_return true;
            }
            auto read(std::span<std::uint8_t> out) -> capy::task<std::size_t> {
                while (rx.empty() && !canceled) {
                    wake.clear();
                    auto [ec] = co_await wake.wait();
                    if (ec) co_return 0;
                }
                if (canceled && rx.empty()) co_return 0;
                auto n = std::min(out.size(), rx.size());
                for (std::size_t i = 0; i < n; ++i) { out[i] = rx.front(); rx.pop_front(); }
                co_return n;
            }
            auto cancel() noexcept -> void { canceled = true; wake.set(); }
        };
        auto opens = std::make_shared<int>(0);
        auto dot = dns::make_routed_tls_query([opens](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
            int n = ++(*opens);
            return pro::make_proxy<dns::TlsDnsStreamFacade, FakeDotStream>(n == 1);
        }, std::chrono::seconds(2));
        require(dot.has_value(), "create routed DoT query");
        corosio::io_context dot_io;
        auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
        dns::QueryMessage q{0x1234, 0x0100, {"liveness.test", 1}, std::nullopt};
        bool ok1 = false, ok2 = false;
        std::chrono::milliseconds retry_ms{0};
        capy::run_async(dot_io.get_executor())([&]() -> capy::task<> {
            auto r1 = co_await (*dot)(dot_io, ep, q, 0x1234, std::chrono::steady_clock::now() + std::chrono::seconds(5),
                dns::default_upstream_receive_budget(), {});
            ok1 = r1.has_value() && r1->rcode == 0;
            auto t0 = std::chrono::steady_clock::now();
            auto r2 = co_await (*dot)(dot_io, ep, q, 0x1235, t0 + std::chrono::seconds(8),
                dns::default_upstream_receive_budget(), {});
            retry_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
            ok2 = r2.has_value() && r2->rcode == 0;
            dns::stop_tls_queries(dot_io);
        }());
        dot_io.run();
        require(ok1 && ok2 && *opens == 2 && retry_ms >= std::chrono::milliseconds(1800) && retry_ms < std::chrono::milliseconds(6000),
            "DoT reused connection blackhole triggers 2s liveness timeout and 1-shot retry");
    }

    std::cout << "BATCH 166 EXTRA DNS TRANSPORTS UNIT TESTS PASSED\n";
    return 0;
}
