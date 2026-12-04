// RFC 5780 STUN NAT Mapping & Filtering Behavior codec, classifier & live probe.
export module cli.stun_rfc5780;
import std;
import crypto;
import encoding.json;
import platform.ip_address;
import platform.os_socket;
import sniff.stun;

export namespace cli::stun {
    struct Endpoint {
        bool ipv6 = false;
        std::array<std::uint8_t, 16> addr{};
        std::uint16_t port = 0;
        std::uint32_t scope_id = 0;

        [[nodiscard]] auto operator==(Endpoint const& o) const noexcept -> bool {
            if (ipv6 != o.ipv6 || port != o.port) return false;
            auto len = ipv6 ? std::size_t{16} : std::size_t{4};
            return std::ranges::equal(std::span(addr).first(len), std::span(o.addr).first(len));
        }
        [[nodiscard]] auto same_ip(Endpoint const& o) const noexcept -> bool {
            if (ipv6 != o.ipv6) return false;
            auto len = ipv6 ? std::size_t{16} : std::size_t{4};
            return std::ranges::equal(std::span(addr).first(len), std::span(o.addr).first(len));
        }
        [[nodiscard]] auto same_peer(Endpoint const& o) const noexcept -> bool {
            return *this == o && (!ipv6 || scope_id == o.scope_id);
        }
        [[nodiscard]] auto format() const -> std::string {
            if (ipv6) return std::format("[{}]:{}", platform::format_ipv6(addr), port);
            std::array<std::uint8_t, 4> v4{};
            std::copy_n(addr.begin(), 4, v4.begin());
            return std::format("{}:{}", platform::format_ipv4(v4), port);
        }
    };

    enum class NatMapping : std::uint8_t {
        unknown, direct, endpoint_independent, address_dependent, address_and_port_dependent
    };
    enum class NatFiltering : std::uint8_t {
        unknown, endpoint_independent, address_dependent, address_and_port_dependent
    };

    inline auto mapping_name(NatMapping m) noexcept -> std::string_view {
        switch (m) {
        case NatMapping::direct: return "Direct";
        case NatMapping::endpoint_independent: return "Endpoint-Independent";
        case NatMapping::address_dependent: return "Address-Dependent";
        case NatMapping::address_and_port_dependent: return "Address-and-Port-Dependent";
        case NatMapping::unknown: return "Unknown";
        }
        return "Unknown";
    }

    inline auto filtering_name(NatFiltering f) noexcept -> std::string_view {
        switch (f) {
        case NatFiltering::endpoint_independent: return "Endpoint-Independent";
        case NatFiltering::address_dependent: return "Address-Dependent";
        case NatFiltering::address_and_port_dependent: return "Address-and-Port-Dependent";
        case NatFiltering::unknown: return "Unknown";
        }
        return "Unknown";
    }

    struct BindingResponse {
        std::optional<Endpoint> mapped;
        std::optional<Endpoint> other;
        std::optional<Endpoint> origin;
    };

    struct NatBehaviorReport {
        std::string server;
        std::optional<Endpoint> mapped_address;
        std::optional<Endpoint> other_address;
        NatMapping mapping = NatMapping::unknown;
        NatFiltering filtering = NatFiltering::unknown;
        double rtt_ms = 0.0;
        bool other_address_supported = false;
    };

    inline auto build_binding_request(std::span<std::uint8_t const, 12> tx_id,
        bool change_ip = false, bool change_port = false) -> std::vector<std::uint8_t> {
        bool has_change = change_ip || change_port;
        std::uint16_t attr_len = has_change ? 8u : 0u;
        std::vector<std::uint8_t> out(20u + attr_len, 0);
        out[0] = 0x00; out[1] = 0x01; // Binding Request
        out[2] = static_cast<std::uint8_t>(attr_len >> 8);
        out[3] = static_cast<std::uint8_t>(attr_len & 0xffu);
        out[4] = 0x21; out[5] = 0x12; out[6] = 0xa4; out[7] = 0x42; // RFC 5389 Magic Cookie
        std::ranges::copy(tx_id, out.begin() + 8);
        if (has_change) {
            out[20] = 0x00; out[21] = 0x03; // CHANGE-REQUEST (RFC 5780 §7.2)
            out[22] = 0x00; out[23] = 0x04;
            out[27] = static_cast<std::uint8_t>((change_ip ? 0x04u : 0u) | (change_port ? 0x02u : 0u));
        }
        return out;
    }

    inline auto parse_addr_attr(std::span<std::uint8_t const> pkt, std::size_t off,
        std::uint16_t len, bool xored) noexcept -> std::optional<Endpoint> {
        if (len < 8 || off + len > pkt.size()) return std::nullopt;
        std::uint8_t fam = pkt[off + 1];
        std::uint16_t port = (std::uint16_t(pkt[off + 2]) << 8) | pkt[off + 3];
        if (xored) port ^= 0x2112u;
        Endpoint ep{};
        ep.port = port;
        if (fam == 0x01 && len >= 8) {
            ep.ipv6 = false;
            std::copy_n(pkt.begin() + static_cast<std::ptrdiff_t>(off + 4), 4, ep.addr.begin());
            if (xored) {
                ep.addr[0] ^= 0x21; ep.addr[1] ^= 0x12; ep.addr[2] ^= 0xa4; ep.addr[3] ^= 0x42;
            }
            return ep;
        }
        if (fam == 0x02 && len >= 20) {
            ep.ipv6 = true;
            std::copy_n(pkt.begin() + static_cast<std::ptrdiff_t>(off + 4), 16, ep.addr.begin());
            if (xored) {
                for (std::size_t i = 0; i < 16; ++i) ep.addr[i] ^= pkt[4 + i];
            }
            return ep;
        }
        return std::nullopt;
    }

    inline auto parse_binding_response(std::span<std::uint8_t const> pkt,
        std::span<std::uint8_t const, 12> expected_tx_id) noexcept -> std::optional<BindingResponse> {
        if (pkt.size() < 20 || !sniff::stun_datagram(pkt)) return std::nullopt;
        std::uint16_t msg_type = (std::uint16_t(pkt[0]) << 8) | pkt[1];
        if (msg_type != 0x0101u) return std::nullopt;
        if (!std::ranges::equal(pkt.subspan(8, 12), expected_tx_id)) return std::nullopt;
        std::uint16_t msg_len = (std::uint16_t(pkt[2]) << 8) | pkt[3];
        if (20u + msg_len > pkt.size()) return std::nullopt;
        auto end = std::size_t{20} + msg_len;
        BindingResponse res{};
        std::optional<Endpoint> fallback_mapped;
        std::optional<Endpoint> fallback_other;
        std::size_t off = 20;
        while (off + 4 <= end) {
            std::uint16_t type = (std::uint16_t(pkt[off]) << 8) | pkt[off + 1];
            std::uint16_t len = (std::uint16_t(pkt[off + 2]) << 8) | pkt[off + 3];
            off += 4;
            if (off + len > end) break;
            if (type == 0x0020u) res.mapped = parse_addr_attr(pkt, off, len, true);
            else if (type == 0x0001u && !fallback_mapped) fallback_mapped = parse_addr_attr(pkt, off, len, false);
            else if (type == 0x802cu) res.other = parse_addr_attr(pkt, off, len, false);
            else if (type == 0x0005u && !fallback_other) fallback_other = parse_addr_attr(pkt, off, len, false);
            else if (type == 0x802bu || type == 0x0004u) {
                if (!res.origin) res.origin = parse_addr_attr(pkt, off, len, false);
            }
            off += (std::size_t{len} + 3u) & ~std::size_t{3};
        }
        if (!res.mapped) res.mapped = fallback_mapped;
        if (!res.other) res.other = fallback_other;
        if (!res.mapped) return std::nullopt;
        return res;
    }

    inline auto classify_nat_mapping(std::optional<Endpoint> const& local,
        Endpoint const& test1_mapped,
        std::optional<Endpoint> const& test2_mapped,
        std::optional<Endpoint> const& test3_mapped) noexcept -> NatMapping {
        if (local && *local == test1_mapped) return NatMapping::direct;
        if (!test2_mapped) return NatMapping::unknown;
        if (test1_mapped == *test2_mapped) return NatMapping::endpoint_independent;
        if (!test3_mapped) return NatMapping::unknown;
        if (*test2_mapped == *test3_mapped) return NatMapping::address_dependent;
        return NatMapping::address_and_port_dependent;
    }

    inline auto classify_nat_filtering(bool change_ip_port_replied, bool change_port_replied) noexcept -> NatFiltering {
        if (change_ip_port_replied) return NatFiltering::endpoint_independent;
        if (change_port_replied) return NatFiltering::address_dependent;
        return NatFiltering::address_and_port_dependent;
    }

    inline auto format_report_json(NatBehaviorReport const& r) -> std::string {
        std::string out = std::format("{{\"server\":{},\"rtt_ms\":{:.2f},\"other_address_supported\":{}",
            encoding::json_quote(r.server), r.rtt_ms, r.other_address_supported ? "true" : "false");
        if (r.mapped_address) out += std::format(",\"mapped_address\":{}", encoding::json_quote(r.mapped_address->format()));
        if (r.other_address) out += std::format(",\"other_address\":{}", encoding::json_quote(r.other_address->format()));
        out += std::format(",\"mapping\":{},\"filtering\":{}}}\n",
            encoding::json_quote(mapping_name(r.mapping)), encoding::json_quote(filtering_name(r.filtering)));
        return out;
    }

    inline auto format_report_text(NatBehaviorReport const& r) -> std::string {
        std::string out = std::format("Server: {}\nMapped Address: {}\nRTT: {:.2f} ms\n",
            r.server, r.mapped_address ? r.mapped_address->format() : "none", r.rtt_ms);
        if (r.other_address) out += std::format("Other Address: {}\n", r.other_address->format());
        out += std::format("NAT Mapping: {}\nNAT Filtering: {}\n",
            mapping_name(r.mapping), filtering_name(r.filtering));
        return out;
    }

    namespace detail {
        [[nodiscard]] inline auto to_peer(Endpoint const& ep) noexcept -> platform::SocketPeer {
            return {static_cast<std::uint8_t>(ep.ipv6 ? 6 : 4), ep.addr, ep.port, ep.scope_id};
        }

        [[nodiscard]] inline auto from_peer(platform::SocketPeer const& p) noexcept -> std::optional<Endpoint> {
            if (p.family != 4 && p.family != 6) return std::nullopt;
            return Endpoint{p.family == 6, p.address, p.port, p.scope_id};
        }

        struct ExchangeOutcome {
            enum class Status : std::uint8_t { replied, timeout, error } status = Status::timeout;
            std::optional<BindingResponse> response;
        };

        inline auto exchange_once(std::uintptr_t fd, Endpoint const& dest, Endpoint const& expected_src,
            std::uint32_t timeout_ms, bool change_ip, bool change_port, double* rtt_ms = nullptr)
            -> ExchangeOutcome {
            std::array<std::uint8_t, 12> tx{};
            if (!crypto::random_bytes(tx)) return {ExchangeOutcome::Status::error, std::nullopt};
            auto req = build_binding_request(tx, change_ip, change_port);
            auto const peer = to_peer(dest);
            auto const per_try = std::max<std::uint32_t>(250u, timeout_ms / 2u);
            for (int attempt = 0; attempt < 2; ++attempt) {
                auto const t0 = std::chrono::steady_clock::now();
                if (!platform::socket_sendto_peer(fd, peer, req)) return {ExchangeOutcome::Status::error, std::nullopt};
                auto const deadline = t0 + std::chrono::milliseconds(per_try);
                while (std::chrono::steady_clock::now() < deadline) {
                    auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - std::chrono::steady_clock::now()).count();
                    if (rem <= 0) break;
                    auto const ws = platform::wait_socket_status(fd, false, static_cast<std::uint32_t>(rem));
                    if (ws == platform::SocketWaitStatus::error) return {ExchangeOutcome::Status::error, std::nullopt};
                    if (ws == platform::SocketWaitStatus::timeout) break;
                    std::array<std::uint8_t, 1024> rx{};
                    platform::SocketPeer src_peer{};
                    auto const rr = platform::socket_recvfrom_peer_status(fd, rx, &src_peer);
                    if (rr.status == platform::RecvFromResult::Status::error) return {ExchangeOutcome::Status::error, std::nullopt};
                    if (rr.status == platform::RecvFromResult::Status::would_block ||
                        rr.status == platform::RecvFromResult::Status::oversized || rr.bytes < 20) continue;
                    auto src_ep = from_peer(src_peer);
                    if (!src_ep || !src_ep->same_peer(expected_src)) continue;
                    if (auto parsed = parse_binding_response(std::span(rx).first(rr.bytes), tx)) {
                        if (rtt_ms) *rtt_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                        return {ExchangeOutcome::Status::replied, parsed};
                    }
                }
            }
            return {ExchangeOutcome::Status::timeout, std::nullopt};
        }
    }

    inline auto probe_nat_behavior(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms = 3000)
        -> std::expected<NatBehaviorReport, std::string> {
        auto const endpoints = platform::resolve_socket_endpoints(host, port, true);
        if (endpoints.empty()) return std::unexpected("STUN server resolution failed");

        for (auto const& ep : endpoints) {
            auto primary = detail::from_peer(ep);
            if (!primary) continue;
            auto sock = platform::open_udp_probe_socket(ep.family);
            if (!sock) continue;
            auto const fd = sock.get();
            double rtt = 0.0;
            auto t1_out = detail::exchange_once(fd, *primary, *primary, timeout_ms, false, false, &rtt);
            if (t1_out.status != detail::ExchangeOutcome::Status::replied || !t1_out.response || !t1_out.response->mapped)
                continue;
            auto const& t1 = *t1_out.response;

            NatBehaviorReport report{};
            report.server = std::format("{}:{}", host, port);
            report.mapped_address = t1.mapped;
            report.other_address = t1.other;
            report.rtt_ms = rtt;

            std::optional<Endpoint> local_ep;
            if (auto lpeer = platform::query_local_endpoint(fd)) {
                local_ep = detail::from_peer(*lpeer);
                if (local_ep) {
                    auto const len = local_ep->ipv6 ? std::size_t{16} : std::size_t{4};
                    bool const wildcard = std::ranges::all_of(std::span(local_ep->addr).first(len),
                        [](auto b) { return b == 0; });
                    if (wildcard) {
                        if (auto egress_sock = platform::open_udp_probe_socket(ep.family);
                            egress_sock && platform::connect_udp_socket_peer(egress_sock.get(), ep)) {
                            if (auto epeer = platform::query_local_endpoint(egress_sock.get());
                                epeer && epeer->family == ep.family) {
                                local_ep->addr = epeer->address;
                            }
                        }
                    }
                }
            }

            if (!t1.other || t1.other->ipv6 != primary->ipv6 || t1.other->same_ip(*primary) ||
                t1.other->port == 0 || t1.other->port == primary->port) {
                report.other_address_supported = false;
                report.mapping = (local_ep && *local_ep == *t1.mapped) ? NatMapping::direct : NatMapping::unknown;
                report.filtering = NatFiltering::unknown;
                return report;
            }
            report.other_address_supported = true;

            Endpoint other_ep = *t1.other;
            if (other_ep.ipv6 && other_ep.scope_id == 0) other_ep.scope_id = primary->scope_id;
            Endpoint alt_ip_pri_port = other_ep;
            alt_ip_pri_port.port = primary->port;
            Endpoint pri_ip_alt_port = *primary;
            pri_ip_alt_port.port = other_ep.port;

            // Mapping Test II: alternate IP, primary port
            auto m2 = detail::exchange_once(fd, alt_ip_pri_port, alt_ip_pri_port, timeout_ms, false, false);
            std::optional<Endpoint> m2_mapped = (m2.status == detail::ExchangeOutcome::Status::replied && m2.response)
                ? m2.response->mapped : std::nullopt;
            std::optional<Endpoint> m3_mapped;
            if (m2_mapped && !(*m2_mapped == *t1.mapped)) {
                // Mapping Test III: alternate IP, alternate port
                auto m3 = detail::exchange_once(fd, other_ep, other_ep, timeout_ms, false, false);
                if (m3.status == detail::ExchangeOutcome::Status::replied && m3.response) m3_mapped = m3.response->mapped;
            }
            report.mapping = classify_nat_mapping(local_ep, *t1.mapped, m2_mapped, m3_mapped);

            // Filtering Test II & III use fresh unbound sockets with a baseline Test I check so send/socket errors yield unknown.
            auto run_filter_probe = [&](bool change_ip, bool change_port, Endpoint const& expected_src)
                -> detail::ExchangeOutcome::Status {
                auto fsock = platform::open_udp_probe_socket(ep.family);
                if (!fsock) return detail::ExchangeOutcome::Status::error;
                auto base = detail::exchange_once(fsock.get(), *primary, *primary, timeout_ms, false, false);
                if (base.status != detail::ExchangeOutcome::Status::replied || !base.response || !base.response->mapped)
                    return detail::ExchangeOutcome::Status::error;
                return detail::exchange_once(fsock.get(), *primary, expected_src, timeout_ms, change_ip, change_port).status;
            };
            using Status = detail::ExchangeOutcome::Status;
            auto const f2 = run_filter_probe(true, true, other_ep);
            if (f2 == Status::replied) {
                report.filtering = NatFiltering::endpoint_independent;
            } else if (f2 == Status::error) {
                report.filtering = NatFiltering::unknown;
            } else {
                auto const f3 = run_filter_probe(false, true, pri_ip_alt_port);
                if (f3 == Status::replied) report.filtering = NatFiltering::address_dependent;
                else if (f3 == Status::error) report.filtering = NatFiltering::unknown;
                else report.filtering = NatFiltering::address_and_port_dependent;
            }
            return report;
        }
        return std::unexpected("STUN RFC 5780 probe failed or timed out");
    }
}
