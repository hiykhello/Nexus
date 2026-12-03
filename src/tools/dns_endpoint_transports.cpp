module cli.dns_endpoint_transports;
import std;
import capy;
import corosio;
import config;
import cli.tailscale_outbound;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import functional;
import net.datagram_frame;
import platform.ip_address;
import relay;
import rules;

namespace cli {
    namespace {
        using namespace endpoint_dns_wire;

        struct VpnDnsRegistry {
            mutable std::mutex mu;
            VpnDnsLookup lookup;
        };

        auto vpn_dns_registry() -> VpnDnsRegistry& {
            static VpnDnsRegistry reg;
            return reg;
        }

        auto make_nxdomain_response(dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81; (*wire)[3] = 0x83;
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            return parsed ? std::expected<dns::Response, dns::detail::UdpError>(std::move(*parsed))
                          : std::unexpected(dns::detail::UdpError::protocol);
        }

        auto make_local_tailscale_response(tailscale_outbound::DnsQueryPlan const& plan,
                                           dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81; (*wire)[3] = 0x80;
            std::uint16_t count = 0;
            auto const ttl = plan.ttl_s ? plan.ttl_s : 600u;
            if (query.question.type == 1 || query.question.type == 255) {
                for (auto const& a : plan.ipv4) {
                    if (count >= 32) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, 4);
                    wire->insert(wire->end(), a.begin(), a.end()); ++count;
                }
            }
            if (query.question.type == 28 || query.question.type == 255) {
                for (auto const& a : plan.ipv6) {
                    if (count >= 64) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, 16);
                    wire->insert(wire->end(), a.begin(), a.end()); ++count;
                }
            }
            if (query.question.type == 12 || query.question.type == 255) {
                for (auto const& target : plan.ptr_targets) {
                    if (count >= 64) break;
                    std::vector<std::uint8_t> rdata;
                    if (!encode_dns_labels(target, rdata) || rdata.size() > 255) continue;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, static_cast<std::uint16_t>(rdata.size()));
                    wire->insert(wire->end(), rdata.begin(), rdata.end()); ++count;
                }
            }
            (*wire)[6] = static_cast<std::uint8_t>(count >> 8); (*wire)[7] = static_cast<std::uint8_t>(count & 0xff);
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            return parsed ? std::expected<dns::Response, dns::detail::UdpError>(std::move(*parsed))
                          : std::unexpected(dns::detail::UdpError::protocol);
        }

        // Routes endpoint DNS TCP fallback strictly through the endpoint's userspace tunnel.
        auto query_tunnel_tcp(corosio::io_context& context, relay::Server& server, std::size_t outbound,
                              corosio::endpoint ep, dns::QueryMessage const& query, dns::Bytes const& encoded,
                              std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                              dns::InputBudget& budget, std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            auto lease = server.acquire_session();
            if (!lease) co_return std::unexpected(Error::budget_exhausted);
            relay::Session session(context);
            server.attach_session(session, std::move(*lease));
            session.relaying = true;
            auto cancel_all = [&]() noexcept {
                if (session.tunnel) session.tunnel->cancel();
                session.close();
            };
            struct Guard { relay::Session& s; ~Guard() { if (s.tunnel) s.tunnel->cancel(); s.close(); } } guard{session};
            std::stop_callback stop_cb(stop, cancel_all);
            auto conn = co_await server.open_stream(session, outbound, ep, deadline);
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (conn != relay::PacketConnectResult::connected || !session.tunnel)
                co_return std::unexpected(conn == relay::PacketConnectResult::timeout ? Error::timeout : Error::transport);
            std::vector<std::uint8_t> frame;
            frame.reserve(2 + encoded.size());
            append_be16(frame, static_cast<std::uint16_t>(encoded.size()));
            frame.insert(frame.end(), encoded.begin(), encoded.end());
            auto [send_to, sent] = co_await await_with_deadline(session.tunnel->send(frame), deadline, cancel_all);
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (send_to || !sent || !*sent) co_return std::unexpected(send_to ? Error::timeout : Error::transport);
            std::vector<std::uint8_t> rx;
            std::array<std::uint8_t, 4096> chunk{};
            while (rx.size() < 2) {
                auto [rd_to, rd_res] = co_await await_with_deadline(session.tunnel->read(chunk), deadline, cancel_all);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (rd_to) co_return std::unexpected(Error::timeout);
                if (!rd_res || !*rd_res) co_return std::unexpected(Error::transport);
                if (**rd_res == 0) co_return std::unexpected(Error::truncated);
                rx.insert(rx.end(), chunk.begin(), chunk.begin() + **rd_res);
            }
            std::size_t const expected_len = (std::size_t(rx[0]) << 8u) | rx[1];
            if (expected_len < 12) co_return std::unexpected(Error::protocol);
            while (rx.size() - 2 < expected_len) {
                auto [rd_to, rd_res] = co_await await_with_deadline(session.tunnel->read(chunk), deadline, cancel_all);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (rd_to) co_return std::unexpected(Error::timeout);
                if (!rd_res || !*rd_res) co_return std::unexpected(Error::transport);
                if (**rd_res == 0) co_return std::unexpected(Error::truncated);
                rx.insert(rx.end(), chunk.begin(), chunk.begin() + **rd_res);
            }
            std::optional<dns::InputBudget::Lease> budget_lease;
            if (&budget != &dns::default_upstream_receive_budget()) {
                budget_lease = budget.acquire(expected_len);
                if (!budget_lease) co_return std::unexpected(Error::budget_exhausted);
            }
            dns::Bytes wire(rx.begin() + 2, rx.begin() + 2 + expected_len);
            auto parsed = dns::parse_owned_response(std::move(wire), id, query.question);
            if (!parsed) co_return std::unexpected(Error::protocol);
            co_return std::move(*parsed);
        }

        // Routes endpoint DNS UDP (with tunneled TCP fallback on TC) strictly through the endpoint tunnel; fails closed.
        auto query_tunnel_endpoint(corosio::io_context& context, relay::Server& server, std::size_t outbound,
                                   corosio::endpoint ep, dns::QueryMessage const& query, std::uint16_t id,
                                   std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget,
                                   std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            dns::QueryMessage wired = query;
            wired.id = id;
            auto encoded = dns::encode_query(wired);
            if (!encoded || encoded->size() > 65535) co_return std::unexpected(Error::invalid_query);

            std::expected<dns::Response, Error> udp_res = std::unexpected(Error::transport);
            {
                auto lease = server.acquire_session();
                if (!lease) co_return std::unexpected(Error::budget_exhausted);
                relay::Session session(context);
                server.attach_session(session, std::move(*lease));
                session.relaying = true;
                std::unique_ptr<relay::PacketTunnel> tunnel;
                auto cancel_all = [&]() noexcept {
                    if (tunnel) tunnel->cancel();
                    if (session.tunnel) session.tunnel->cancel();
                    session.close();
                };
                struct Guard {
                    relay::Session& s;
                    std::unique_ptr<relay::PacketTunnel>& t;
                    ~Guard() { if (t) t->cancel(); if (s.tunnel) s.tunnel->cancel(); s.close(); }
                } guard{session, tunnel};
                std::stop_callback stop_cb(stop, cancel_all);
                tunnel = server.open_packet_tunnel(session, outbound);
                if (!tunnel) co_return std::unexpected(Error::transport);
                auto target = endpoint_to_proxy_address(ep);
                auto conn = co_await tunnel->connect_until(target, deadline);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (conn != relay::PacketConnectResult::connected)
                    co_return std::unexpected(conn == relay::PacketConnectResult::timeout ? Error::timeout : Error::transport);
                auto pt = tunnel->transport();
                if (pt.needs_uot_request) co_return std::unexpected(Error::transport);
                auto pkt = net::encode_datagram(pt.framing, target, *encoded);
                if (!pkt) co_return std::unexpected(Error::invalid_query);
                auto [tx_to, tx_ok] = co_await await_with_deadline(tunnel->send(*pkt), deadline, cancel_all);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (tx_to || !tx_ok || !*tx_ok) co_return std::unexpected(tx_to ? Error::timeout : Error::transport);
                net::DatagramDecoder decoder(pt.framing, target);
                std::array<std::uint8_t, 8192> buf{};
                bool got = false;
                while (!got) {
                    auto [rd_to, rd_res] = co_await await_with_deadline(tunnel->read(buf), deadline, cancel_all);
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (rd_to) co_return std::unexpected(Error::timeout);
                    if (!rd_res || !*rd_res || **rd_res == 0) co_return std::unexpected(Error::transport);
                    auto span = std::span(buf).first(**rd_res);
                    while (!span.empty()) {
                        auto feed = decoder.feed(span);
                        span = span.subspan(feed.consumed);
                        if (feed.status == net::DatagramStatus::accepted) {
                            auto dg = decoder.packet();
                            if (dg) {
                                std::optional<dns::InputBudget::Lease> budget_lease;
                                if (&budget != &dns::default_upstream_receive_budget()) {
                                    budget_lease = budget.acquire(dg->payload.size());
                                    if (!budget_lease) co_return std::unexpected(Error::budget_exhausted);
                                }
                                dns::Bytes wire(dg->payload.begin(), dg->payload.end());
                                auto parsed = dns::parse_owned_response(std::move(wire), id, query.question);
                                (void)decoder.consume();
                                if (parsed) { udp_res = std::move(*parsed); got = true; break; }
                            } else (void)decoder.consume();
                        } else if (feed.status != net::DatagramStatus::incomplete) {
                            co_return std::unexpected(Error::protocol);
                        }
                    }
                }
            }
            if (udp_res && (udp_res->flags & 0x0200u) != 0) {
                auto tcp_res = co_await query_tunnel_tcp(context, server, outbound, ep, query, *encoded, id, deadline, budget, stop);
                if (tcp_res) co_return std::move(*tcp_res);
                co_return std::unexpected(tcp_res.error());
            }
            co_return udp_res;
        }

        auto forward_to_endpoints(corosio::io_context& context, std::optional<std::size_t> endpoint_outbound,
                                  std::span<corosio::endpoint const> endpoints,
                                  dns::QueryMessage const& query, std::uint16_t id,
                                  std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget,
                                  std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            auto* server = relay::Server::from_context(context);
            if (endpoints.empty() || !server || !endpoint_outbound || *endpoint_outbound < 2)
                co_return std::unexpected(Error::transport);
            Error last = Error::transport;
            for (auto const& ep : endpoints) {
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
                auto res = co_await query_tunnel_endpoint(context, *server, *endpoint_outbound, ep, query, id, deadline, budget, stop);
                if (res) co_return std::move(*res);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                last = res.error();
            }
            co_return std::unexpected(last);
        }

        auto prepare_tailscale_dns(config::DnsServer const& server, std::optional<std::size_t> endpoint_outbound)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("Tailscale DNS server requires endpoint tag");
            auto tag = server.endpoint_tag;
            bool accept_default = server.accept_default_resolvers;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [tag = std::move(tag), accept_default, accept_search, endpoint_outbound](
                    corosio::io_context& context, corosio::endpoint, dns::QueryMessage const& query,
                    std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                    dns::InputBudget& budget, std::stop_token stop)
                    -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                    using Error = dns::detail::UdpError;
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    auto plan = tailscale_outbound::resolve_dns_query(
                        tag, query.question.name, query.question.type, accept_default, accept_search);
                    switch (plan.action) {
                    case tailscale_outbound::DnsAction::not_ready:
                        co_return std::unexpected(Error::transport);
                    case tailscale_outbound::DnsAction::no_default_resolvers:
                    case tailscale_outbound::DnsAction::nxdomain:
                        co_return make_nxdomain_response(query, id);
                    case tailscale_outbound::DnsAction::answer_local:
                        co_return make_local_tailscale_response(plan, query, id);
                    case tailscale_outbound::DnsAction::forward: {
                        std::optional<dns::Response> last_nx;
                        Error last_err = Error::transport;
                        auto orig_norm = normalize_label(query.question.name);
                        for (auto const& step : plan.forwards) {
                            std::vector<corosio::endpoint> eps;
                            eps.reserve(step.upstreams.size());
                            for (auto const& u : step.upstreams) {
                                if (auto ep = ip_to_endpoint(u.address, u.port)) eps.push_back(*ep);
                            }
                            if (eps.empty()) continue;
                            dns::QueryMessage fwd = query;
                            fwd.question.name = step.query_name;
                            auto res = co_await forward_to_endpoints(context, endpoint_outbound, eps, fwd, id, deadline, budget, stop);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            bool expanded = normalize_label(step.query_name) != orig_norm;
                            if (res->rcode != 3) {
                                if (expanded) co_return reanchor_search_response(*res, step.query_name, query, id);
                                co_return std::move(*res);
                            }
                            last_nx.emplace(std::move(*res));
                        }
                        if (last_nx) co_return make_nxdomain_response(query, id);
                        co_return std::unexpected(last_err);
                    }
                    }
                    co_return std::unexpected(Error::transport);
                }
            };
        }

        auto prepare_vpn_dns(config::DnsServer const& server, std::optional<std::size_t> endpoint_outbound)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("VPN DNS server requires endpoint tag");
            auto kind = server.kind;
            auto tag = server.endpoint_tag;
            bool accept_default = server.accept_default_resolvers;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [kind, tag = std::move(tag), accept_default, accept_search, endpoint_outbound](
                    corosio::io_context& context, corosio::endpoint, dns::QueryMessage const& query,
                    std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                    dns::InputBudget& budget, std::stop_token stop)
                    -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                    using Error = dns::detail::UdpError;
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    auto snap = lookup_vpn_dns(kind, tag);
                    if (!snap || snap->servers.empty()) co_return std::unexpected(Error::transport);
                    if (snap->is_default && !accept_default) co_return make_nxdomain_response(query, id);
                    std::vector<corosio::endpoint> eps;
                    eps.reserve(snap->servers.size());
                    for (auto const& s : snap->servers) {
                        if (auto ep = ip_to_endpoint(s.address, s.port)) eps.push_back(*ep);
                    }
                    if (eps.empty()) co_return std::unexpected(Error::transport);
                    auto orig_norm = normalize_label(query.question.name);
                    if (accept_search && !orig_norm.empty() && !orig_norm.contains('.') && !snap->search_domains.empty()) {
                        std::optional<dns::Response> last_nx;
                        Error last_err = Error::transport;
                        for (auto const& sd : snap->search_domains) {
                            auto sd_norm = normalize_label(sd);
                            if (sd_norm.empty()) continue;
                            dns::QueryMessage fwd = query;
                            fwd.question.name = orig_norm + "." + sd_norm;
                            auto res = co_await forward_to_endpoints(context, endpoint_outbound, eps, fwd, id, deadline, budget, stop);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            if (res->rcode != 3) co_return reanchor_search_response(*res, fwd.question.name, query, id);
                            last_nx.emplace(std::move(*res));
                        }
                        if (last_nx) co_return make_nxdomain_response(query, id);
                        co_return std::unexpected(last_err);
                    }
                    if (!accept_default && !snap->search_domains.empty() &&
                        !domain_matches_search(orig_norm, snap->search_domains)) {
                        co_return make_nxdomain_response(query, id);
                    }
                    co_return co_await forward_to_endpoints(context, endpoint_outbound, eps, query, id, deadline, budget, stop);
                }
            };
        }
    }

    auto register_vpn_dns_lookup(VpnDnsLookup lookup) -> void {
        auto& reg = vpn_dns_registry();
        std::lock_guard lk(reg.mu);
        reg.lookup = std::move(lookup);
    }

    auto clear_vpn_dns_lookup() noexcept -> void {
        auto& reg = vpn_dns_registry();
        std::lock_guard lk(reg.mu);
        reg.lookup = {};
    }

    auto lookup_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag)
        -> std::optional<VpnDnsSnapshotData> {
        VpnDnsLookup fn;
        {
            auto& reg = vpn_dns_registry();
            std::lock_guard lk(reg.mu);
            fn = reg.lookup;
        }
        return fn ? fn(kind, endpoint_tag) : std::nullopt;
    }

    auto collect_active_dns_context(config::DnsRouting const& routing) -> ActiveDnsContextSnapshot {
        ActiveDnsContextSnapshot out;
        struct PendingAddr { std::size_t name_idx; rules::ProgramAddress addr; };
        struct PendingDomain { std::size_t name_idx; std::size_t domain_idx; };
        std::vector<PendingAddr> addrs;
        std::vector<PendingDomain> domains;

        auto push_str = [&](std::string s) -> std::size_t {
            out.owned_strings.push_back(std::move(s));
            return out.owned_strings.size() - 1;
        };

        for (auto const& srv : routing.servers) {
            auto name_idx = push_str(srv.name);
            if (srv.kind == config::DnsServerKind::standard && srv.upstream && srv.upstream->host.empty()) {
                rules::ProgramAddress pa{};
                pa.bytes = srv.upstream->address;
                pa.size = srv.upstream->ipv6 ? 16 : 4;
                addrs.push_back({name_idx, pa});
            } else if (srv.kind == config::DnsServerKind::tailscale) {
                auto meta = tailscale_outbound::dns_metadata(srv.endpoint_tag);
                for (auto const& ip_text : meta.server_addresses) {
                    std::string_view host = ip_text;
                    if (auto hp = platform::split_host_port(ip_text, false)) host = hp->host;
                    if (auto ip = platform::parse_ip_address(host)) {
                        addrs.push_back({name_idx, rules::ProgramAddress{ip->bytes, ip->size}});
                    }
                }
                for (auto const& dom : meta.search_domains) {
                    if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
                }
            } else if (srv.kind == config::DnsServerKind::openvpn || srv.kind == config::DnsServerKind::openconnect) {
                if (auto snap = lookup_vpn_dns(srv.kind, srv.endpoint_tag)) {
                    for (auto const& ep : snap->servers) {
                        if (ep.address.size == 4 || ep.address.size == 16)
                            addrs.push_back({name_idx, rules::ProgramAddress{ep.address.bytes, ep.address.size}});
                    }
                    for (auto const& dom : snap->search_domains) {
                        if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
                    }
                }
            }
        }

        out.server_addresses.reserve(addrs.size());
        for (auto const& item : addrs) {
            out.server_addresses.push_back({out.owned_strings[item.name_idx], item.addr});
        }
        out.search_domains.reserve(domains.size());
        for (auto const& item : domains) {
            out.search_domains.push_back({out.owned_strings[item.name_idx], out.owned_strings[item.domain_idx]});
        }
        return out;
    }

    auto prepare_endpoint_dns_transport(config::DnsServer const& server,
                                        std::optional<std::size_t> endpoint_outbound)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        switch (server.kind) {
        case config::DnsServerKind::tailscale: return prepare_tailscale_dns(server, endpoint_outbound);
        case config::DnsServerKind::openvpn:
        case config::DnsServerKind::openconnect: return prepare_vpn_dns(server, endpoint_outbound);
        default: return std::unexpected("unsupported endpoint DNS server kind");
        }
    }
}
