// Async DNS bootstrap, TLS profile construction, and STUN RTT probing for Tailscale endpoints.
export module cli.tailscale_bootstrap;
import std;
import capy;
import corosio;
import crypto;
import cli.tailscale_endpoint;
import dns.corosio_local;
import dns.local_config;
import net.udp_socket;
import platform.ip_address;
import tailscale.derp_selector;
import tailscale.stun;
import tls.profiles;

export namespace cli::tailscale_endpoint::bootstrap_detail {
    namespace io = ::corosio;
    namespace capy = ::capy;
    using Clock = std::chrono::steady_clock;

    inline auto to_corosio_endpoint(net::UdpEndpoint const& value) -> io::endpoint {
        if (value.family == 6) return {io::ipv6_address(value.address), value.port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(value.address.begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), value.port};
    }

    inline auto from_corosio_endpoint(io::endpoint const& ep) noexcept -> net::UdpEndpoint {
        net::UdpEndpoint out{};
        auto const addr = ep.address();
        if (addr.is_v4()) {
            out.family = 4;
            auto b = addr.to_v4().to_bytes();
            std::ranges::copy(b, out.address.begin());
        } else {
            out.family = 6;
            out.address = addr.to_v6().to_bytes();
        }
        out.port = ep.port();
        return out;
    }

    inline auto ip_to_corosio_endpoint(platform::IpAddress const& ip, std::uint16_t port) -> io::endpoint {
        if (ip.size == 16) return {io::ipv6_address(ip.bytes), port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(ip.bytes.begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), port};
    }

    inline auto parse_sha256_pin(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (text.starts_with("sha256-raw:")) text.remove_prefix(11);
        else if (text.starts_with("sha256:")) text.remove_prefix(7);
        if (text.size() != 64) return std::nullopt;
        std::array<std::uint8_t, 32> out{};
        for (auto& byte : out) {
            unsigned v = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + 2, v, 16);
            if (ec != std::errc{} || end != text.data() + 2) return std::nullopt;
            byte = static_cast<std::uint8_t>(v);
            text.remove_prefix(2);
        }
        return out;
    }

    inline auto resolve_host_endpoints(
        io::io_context& context,
        std::string_view host,
        std::uint16_t port,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup,
        Clock::time_point deadline,
        bool const& stopped) -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
        if (stopped || Clock::now() >= deadline || host.empty() || !port) co_return std::unexpected(1);
        if (auto ip = platform::parse_ip_address(host)) {
            co_return std::vector<io::endpoint>{ip_to_corosio_endpoint(*ip, port)};
        }
        if (custom_lookup && *custom_lookup) {
            co_return co_await (*custom_lookup)(context, host, port, deadline);
        }
        std::vector<io::endpoint> out;
        if (bootstrap_server) {
            io::endpoint srv = bootstrap_server->ipv6
                ? io::endpoint{io::ipv6_address(bootstrap_server->address), bootstrap_server->port}
                : [&] {
                      io::ipv4_address::bytes_type b{};
                      std::copy_n(bootstrap_server->address.begin(), 4, b.begin());
                      return io::endpoint{io::ipv4_address(b), bootstrap_server->port};
                  }();
            dns::detail::DirectLocalLookup lookup(context);
            auto res = co_await lookup.resolve(
                srv, bootstrap_server->tcp, dns::detail::AddressStrategy::prefer_ipv4, std::string(host), deadline);
            if ((!res || res->empty()) && !stopped && Clock::now() < deadline) {
                res = co_await lookup.resolve(
                    srv, bootstrap_server->tcp, dns::detail::AddressStrategy::ipv4_only, std::string(host), deadline);
            }
            lookup.finish();
            if (!res || res->empty() || stopped) co_return std::unexpected(1);
            out.reserve(res->size());
            for (auto const& addr : *res) {
                if (addr.size == 4) {
                    io::ipv4_address::bytes_type b{};
                    std::copy_n(addr.bytes.begin(), 4, b.begin());
                    out.emplace_back(io::ipv4_address(b), port);
                } else if (addr.size == 16) {
                    out.emplace_back(io::ipv6_address(addr.bytes), port);
                }
            }
            if (out.empty()) co_return std::unexpected(1);
            co_return out;
        }
        auto snap = dns::system_local_snapshots().acquire();
        if (!snap) co_return std::unexpected(1);
        dns::detail::DirectLocalLookup lookup(context);
        dns::detail::BasicLocalAddressResolver resolver(
            lookup, snap->config, snap->hosts, dns::detail::AddressStrategy::prefer_ipv4, 0, true);
        auto res = co_await resolver.resolve(std::string(host), deadline);
        if (!res || res->empty() || stopped) co_return std::unexpected(1);
        out.reserve(res->size());
        for (auto const& addr : *res) {
            if (addr.size == 4) {
                io::ipv4_address::bytes_type b{};
                std::copy_n(addr.bytes.begin(), 4, b.begin());
                out.emplace_back(io::ipv4_address(b), port);
            } else if (addr.size == 16) {
                out.emplace_back(io::ipv6_address(addr.bytes), port);
            }
        }
        if (out.empty()) co_return std::unexpected(1);
        co_return out;
    }

    struct DynamicResolver {
        io::io_context* context = nullptr;
        std::optional<io::endpoint> static_ep;
        std::string host;
        std::uint16_t port = 443;
        std::optional<BootstrapDnsServer> bootstrap_server;
        std::shared_ptr<BootstrapLookupFn> custom_lookup;
        functional::copyable_function<void(std::vector<io::endpoint> const&)> on_resolved;
        bool stopped = false;

        auto cancel() noexcept -> void { stopped = true; }
        auto static_endpoint() const noexcept -> std::optional<io::endpoint> { return static_ep; }

        auto operator()(Clock::time_point deadline) -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
            if (stopped || Clock::now() >= deadline) co_return std::unexpected(1);
            if (static_ep) {
                std::vector<io::endpoint> v{*static_ep};
                if (on_resolved) on_resolved(v);
                co_return v;
            }
            if (!context) co_return std::unexpected(1);
            auto res = co_await resolve_host_endpoints(
                *context, host, port, bootstrap_server, custom_lookup, deadline, stopped);
            if (res && on_resolved) on_resolved(*res);
            co_return res;
        }
    };

    inline auto build_derp_tls_profile(tailscale::derp_selector::DerpTarget const& target, std::string_view ca_file)
        -> std::expected<tls::ClientProfile, std::string> {
        constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
        auto profile = tls::ClientProfile::load(target.tls_server_name, ca_file, 0x001d, false, alpn);
        if (!profile) return std::unexpected(profile.error());
        if (target.tls_cert_sha256) {
            auto pin = parse_sha256_pin(*target.tls_cert_sha256);
            if (!pin) return std::unexpected("invalid DERPMap CertName SHA-256 pin");
            profile->certificate_pins.push_back(*pin);
        }
        return profile;
    }

    inline auto make_derp_resolver(
        io::io_context& context,
        tailscale::derp_selector::DerpTarget const& target,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup) -> DynamicResolver {
        DynamicResolver r;
        r.context = &context;
        r.host = target.host_name;
        r.port = target.port;
        r.bootstrap_server = bootstrap_server;
        r.custom_lookup = custom_lookup;
        if (target.ipv4 && !target.ipv4_disabled) {
            if (auto ip = platform::parse_ip_address(*target.ipv4))
                r.static_ep = ip_to_corosio_endpoint(*ip, target.port);
        }
        if (!r.static_ep && target.ipv6 && !target.ipv6_disabled) {
            if (auto ip = platform::parse_ip_address(*target.ipv6))
                r.static_ep = ip_to_corosio_endpoint(*ip, target.port);
        }
        return r;
    }

    inline auto probe_derp_stun(
        io::io_context& context,
        tailscale::derp_selector::DerpMapSelector& selector,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup,
        bool const& stopped,
        Clock::time_point deadline,
        functional::copyable_function<void(io::endpoint const&)> on_endpoint = {}) -> capy::task<void> {
        auto targets = selector.probe_targets();
        if (targets.size() < 2) co_return;
        for (auto const& t : targets) {
            if (stopped || Clock::now() >= deadline) co_return;
            std::optional<io::endpoint> ep;
            if (t.ipv4) {
                if (auto ip = platform::parse_ip_address(*t.ipv4)) ep = ip_to_corosio_endpoint(*ip, t.stun_port);
            }
            if (!ep && t.ipv6) {
                if (auto ip = platform::parse_ip_address(*t.ipv6)) ep = ip_to_corosio_endpoint(*ip, t.stun_port);
            }
            if (!ep && !t.host_name.empty()) {
                auto resolved = co_await resolve_host_endpoints(
                    context, t.host_name, t.stun_port, bootstrap_server, custom_lookup,
                    std::min(deadline, Clock::now() + std::chrono::milliseconds(300)), stopped);
                if (resolved && !resolved->empty()) ep = resolved->front();
            }
            if (!ep || stopped) continue;
            if (on_endpoint) on_endpoint(*ep);
            tailscale::stun::Transaction tx{};
            if (!crypto::random_bytes(tx)) continue;
            auto req = tailscale::stun::encode_request(tx);
            io::udp_socket sock(context);
            if (sock.open(ep->address().family())) continue;
            auto probe_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(350));
            auto started = Clock::now();
            auto [sec, sent] = co_await io::timeout(sock.send_to(capy::const_buffer(req.data(), req.size()), *ep), probe_dl);
            if (sec || sent != req.size() || stopped) { sock.close(); continue; }
            std::array<std::uint8_t, 512> buf{};
            io::endpoint from;
            auto [rec, n] = co_await io::timeout(sock.recv_from(capy::mutable_buffer(buf.data(), buf.size()), from), probe_dl);
            sock.close();
            if (rec || !n || stopped) continue;
            auto parsed = tailscale::stun::parse_response(std::span(buf).first(n), tx);
            if (parsed) {
                auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - started);
                selector.record_probe_rtt(t.region_id, t.node_name, std::max(rtt, std::chrono::microseconds(1)));
            }
        }
    }
}
