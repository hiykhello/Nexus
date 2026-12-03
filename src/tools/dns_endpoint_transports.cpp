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
import platform.ip_address;
import rules;

namespace cli {
    namespace {
        struct VpnDnsRegistry {
            mutable std::mutex mu;
            VpnDnsLookup lookup;
        };

        auto vpn_dns_registry() -> VpnDnsRegistry& {
            static VpnDnsRegistry reg;
            return reg;
        }

        auto encode_dns_labels(std::string_view domain, std::vector<std::uint8_t>& out) -> bool {
            while (domain.size() > 1 && domain.ends_with('.')) domain.remove_suffix(1);
            if (domain.empty() || domain.size() > 253) return false;
            std::size_t pos = 0;
            while (pos < domain.size()) {
                auto dot = domain.find('.', pos);
                auto len = (dot == std::string_view::npos ? domain.size() : dot) - pos;
                if (!len || len > 63) return false;
                out.push_back(static_cast<std::uint8_t>(len));
                out.insert(out.end(), domain.begin() + static_cast<std::ptrdiff_t>(pos),
                    domain.begin() + static_cast<std::ptrdiff_t>(pos + len));
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            out.push_back(0);
            return true;
        }

        auto append_be16(std::vector<std::uint8_t>& out, std::uint16_t v) -> void {
            out.push_back(static_cast<std::uint8_t>(v >> 8));
            out.push_back(static_cast<std::uint8_t>(v & 0xff));
        }

        auto append_be32(std::vector<std::uint8_t>& out, std::uint32_t v) -> void {
            out.push_back(static_cast<std::uint8_t>(v >> 24));
            out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
            out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
            out.push_back(static_cast<std::uint8_t>(v & 0xff));
        }

        auto make_nxdomain_response(dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81;
            (*wire)[3] = 0x83; // NXDOMAIN
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            if (!parsed) return std::unexpected(dns::detail::UdpError::protocol);
            return std::move(*parsed);
        }

        auto make_local_tailscale_response(tailscale_outbound::DnsQueryPlan const& plan,
                                           dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81;
            (*wire)[3] = 0x80; // NOERROR
            std::uint16_t count = 0;
            auto ttl = plan.ttl_s ? plan.ttl_s : 600u;

            if (query.question.type == 1 || query.question.type == 255) {
                for (auto const& a : plan.ipv4) {
                    if (count >= 32) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01});
                    append_be32(*wire, ttl);
                    append_be16(*wire, 4);
                    wire->insert(wire->end(), a.begin(), a.end());
                    ++count;
                }
            }
            if (query.question.type == 28 || query.question.type == 255) {
                for (auto const& a : plan.ipv6) {
                    if (count >= 64) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01});
                    append_be32(*wire, ttl);
                    append_be16(*wire, 16);
                    wire->insert(wire->end(), a.begin(), a.end());
                    ++count;
                }
            }
            if (query.question.type == 12 || query.question.type == 255) {
                for (auto const& target : plan.ptr_targets) {
                    if (count >= 64) break;
                    std::vector<std::uint8_t> rdata;
                    if (!encode_dns_labels(target, rdata) || rdata.size() > 255) continue;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01});
                    append_be32(*wire, ttl);
                    append_be16(*wire, static_cast<std::uint16_t>(rdata.size()));
                    wire->insert(wire->end(), rdata.begin(), rdata.end());
                    ++count;
                }
            }
            (*wire)[6] = static_cast<std::uint8_t>(count >> 8);
            (*wire)[7] = static_cast<std::uint8_t>(count & 0xff);
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            if (!parsed) return std::unexpected(dns::detail::UdpError::protocol);
            return std::move(*parsed);
        }

        // Re-anchors answers obtained for a search-expanded FQDN onto the client's original question.
        auto reanchor_search_response(dns::Response const& upstream, dns::QueryMessage const& original, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, original.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81;
            (*wire)[3] = static_cast<std::uint8_t>(0x80u | (upstream.rcode & 0x0fu));
            std::uint16_t count = 0;
            for (auto const& rr : upstream.records) {
                if (rr.section != dns::Section::answer) continue;
                if (rr.data_offset > upstream.wire.size() || rr.data_length > upstream.wire.size() - rr.data_offset) continue;
                auto rd = std::span(upstream.wire).subspan(rr.data_offset, rr.data_length);
                if (rr.type == 1 && rd.size() == 4) {
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01});
                    append_be32(*wire, rr.ttl);
                    append_be16(*wire, 4);
                    wire->insert(wire->end(), rd.begin(), rd.end());
                    ++count;
                } else if (rr.type == 28 && rd.size() == 16) {
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01});
                    append_be32(*wire, rr.ttl);
                    append_be16(*wire, 16);
                    wire->insert(wire->end(), rd.begin(), rd.end());
                    ++count;
                } else if ((rr.type == 5 || rr.type == 12) && rr.cname && !rr.cname->empty()) {
                    std::vector<std::uint8_t> target_wire;
                    if (!encode_dns_labels(*rr.cname, target_wire)) continue;
                    wire->insert(wire->end(), {0xc0, 0x0c});
                    append_be16(*wire, rr.type);
                    append_be16(*wire, 1);
                    append_be32(*wire, rr.ttl);
                    append_be16(*wire, static_cast<std::uint16_t>(target_wire.size()));
                    wire->insert(wire->end(), target_wire.begin(), target_wire.end());
                    ++count;
                }
            }
            (*wire)[6] = static_cast<std::uint8_t>(count >> 8);
            (*wire)[7] = static_cast<std::uint8_t>(count & 0xff);
            std::uint16_t ns_count = 0;
            if (count == 0) {
                for (auto const& rr : upstream.records) {
                    if (rr.section != dns::Section::authority || rr.type != 6 || rr.klass != 1) continue;
                    if (rr.data_offset > upstream.wire.size() || rr.data_length < 20 ||
                        rr.data_length > upstream.wire.size() - rr.data_offset) continue;
                    auto timers = std::span(upstream.wire).subspan(rr.data_offset + rr.data_length - 20, 20);
                    // Re-anchor authority SOA onto original question with root MNAME/RNAME + preserved 20B timers.
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01});
                    append_be32(*wire, rr.ttl);
                    append_be16(*wire, 22);
                    wire->push_back(0x00);
                    wire->push_back(0x00);
                    wire->insert(wire->end(), timers.begin(), timers.end());
                    ++ns_count;
                    break;
                }
            }
            (*wire)[8] = static_cast<std::uint8_t>(ns_count >> 8);
            (*wire)[9] = static_cast<std::uint8_t>(ns_count & 0xff);
            auto parsed = dns::parse_owned_response(std::move(*wire), id, original.question);
            if (!parsed) return std::unexpected(dns::detail::UdpError::protocol);
            return std::move(*parsed);
        }

        auto ip_to_endpoint(platform::IpAddress const& ip, std::uint16_t port) noexcept -> std::optional<corosio::endpoint> {
            if (!port) port = 53;
            if (ip.size == 4) {
                corosio::ipv4_address::bytes_type b{};
                std::copy_n(ip.bytes.begin(), 4, b.begin());
                return corosio::endpoint{corosio::ipv4_address(b), port};
            }
            if (ip.size == 16) {
                return corosio::endpoint{corosio::ipv6_address(ip.bytes), port};
            }
            return std::nullopt;
        }

        auto forward_to_endpoints(corosio::io_context& context, std::span<corosio::endpoint const> endpoints,
                                  dns::QueryMessage const& query, std::uint16_t id,
                                  std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget,
                                  std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            if (endpoints.empty()) co_return std::unexpected(Error::transport);
            Error last = Error::transport;
            for (auto const& ep : endpoints) {
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
                dns::detail::FallbackQuery transport(context, false, &budget, nullptr);
                std::stop_callback cancel(stop, [&]() noexcept { transport.cancel(); });
                auto res = co_await transport.query_borrowed(ep, query, deadline, id);
                if (res) co_return std::move(*res);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                last = res.error();
            }
            co_return std::unexpected(last);
        }

        auto normalize_label(std::string_view raw) -> std::string {
            while (raw.ends_with('.')) raw.remove_suffix(1);
            std::string out(raw);
            for (char& ch : out) {
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            }
            return out;
        }

        auto prepare_tailscale_dns(config::DnsServer const& server)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("Tailscale DNS server requires endpoint tag");
            auto tag = server.endpoint_tag;
            bool accept_default = server.accept_default_resolvers;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [tag = std::move(tag), accept_default, accept_search](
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
                            auto res = co_await forward_to_endpoints(context, eps, fwd, id, deadline, budget, stop);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            bool expanded = normalize_label(step.query_name) != orig_norm;
                            if (res->rcode != 3) {
                                if (expanded) co_return reanchor_search_response(*res, query, id);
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

        auto prepare_vpn_dns(config::DnsServer const& server)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("VPN DNS server requires endpoint tag");
            auto kind = server.kind;
            auto tag = server.endpoint_tag;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [kind, tag = std::move(tag), accept_search](
                    corosio::io_context& context, corosio::endpoint, dns::QueryMessage const& query,
                    std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                    dns::InputBudget& budget, std::stop_token stop)
                    -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                    using Error = dns::detail::UdpError;
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    auto snap = lookup_vpn_dns(kind, tag);
                    if (!snap || snap->servers.empty()) co_return std::unexpected(Error::transport);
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
                            auto res = co_await forward_to_endpoints(context, eps, fwd, id, deadline, budget, stop);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            if (res->rcode != 3) co_return reanchor_search_response(*res, query, id);
                            last_nx.emplace(std::move(*res));
                        }
                        if (last_nx) co_return make_nxdomain_response(query, id);
                        co_return std::unexpected(last_err);
                    }
                    co_return co_await forward_to_endpoints(context, eps, query, id, deadline, budget, stop);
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

    auto prepare_endpoint_dns_transport(config::DnsServer const& server)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        switch (server.kind) {
        case config::DnsServerKind::tailscale: return prepare_tailscale_dns(server);
        case config::DnsServerKind::openvpn:
        case config::DnsServerKind::openconnect: return prepare_vpn_dns(server);
        default: return std::unexpected("unsupported endpoint DNS server kind");
        }
    }
}
