// Cross-platform CONNECT-IP system TUN route & packet filtering policy.
export module cli.masque_tun_policy;
import std;
import masque.connect_ip;
import masque.ip_control;
import masque.ip_packet;
import packet;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;

export namespace cli::masque_tun {
    using Ip = std::array<std::uint8_t, 16>;

    inline auto parse_route(std::string_view text) noexcept -> std::optional<packet::TunCidr> {
        return packet::parse_tun_cidr(text, false);
    }

    inline auto scope_view(masque::ConnectIpScope const& scope) noexcept -> masque::IpRequestScope {
        if (scope.kind == masque::IpTargetKind::any) return {{}, true, scope.protocol};
        return {std::span(&scope.prefix, 1), false, scope.protocol};
    }

    inline auto route_contains(packet::TunCidr const& network, packet::TunCidr const& host) noexcept -> bool {
        return packet::tun_cidr_covers(network, host);
    }

    inline auto last_address(packet::TunCidr prefix) noexcept -> Ip {
        std::size_t const bytes = prefix.family == 4 ? 4u : 16u;
        for (unsigned bit = prefix.prefix; bit < bytes * 8u; ++bit)
            prefix.address[bit / 8u] |= static_cast<std::uint8_t>(128u >> (bit % 8u));
        return prefix.address;
    }

    inline auto valid_endpoint_ip(std::uint8_t family, std::array<std::uint8_t, 16> const& b) noexcept -> bool {
        if (family == 4) return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
        bool zero = std::ranges::all_of(b, [](auto x) { return !x; });
        bool lo = std::ranges::all_of(std::span(b).first<15>(), [](auto x) { return !x; }) && b[15] == 1;
        bool map = std::ranges::all_of(std::span(b).first<10>(), [](auto x) { return !x; }) && b[10] == 255 && b[11] == 255;
        return !zero && !lo && !map && b[0] != 255 && !(b[0] == 254 && (b[1] & 192) == 128);
    }

    inline auto format_cidr(packet::TunCidr const& c) -> std::string {
        auto ip = platform::IpAddress::from_bytes(
            std::span(c.address).first(c.family == 4 ? 4u : 16u));
        return ip ? ip->to_string() + "/" + std::to_string(c.prefix) : std::string{};
    }

    inline auto append_range(std::vector<packet::TunCidr>& routes, std::uint8_t family, Ip first, Ip const& last) noexcept -> bool {
        std::size_t const width = family == 4 ? 4u : 16u;
        while (first <= last) {
            packet::TunCidr route{family, first, static_cast<std::uint8_t>(width * 8u)};
            while (route.prefix > 1) {
                auto wider = route;
                --wider.prefix;
                if (first[wider.prefix / 8u] & (128u >> (wider.prefix % 8u))) break;
                if (last_address(wider) > last) break;
                route = wider;
            }
            if (!std::ranges::contains(routes, route)) {
                if (routes.size() >= 64) return false;
                routes.push_back(route);
            }
            first = last_address(route);
            if (first == last) break;
            for (auto i = width; i && ++first[i - 1] == 0; --i) {}
        }
        return true;
    }

    struct SnapshotResult {
        packet::EndpointTunConfig config;
        std::vector<packet::TunCidr> addresses;
        std::vector<packet::TunCidr> routes;
    };

    inline auto snapshot(std::string_view ifname, std::uint16_t mtu,
                         std::span<const masque::AddressEntry> addresses,
                         std::span<const masque::RouteEntry> advertised,
                         std::span<const packet::TunCidr> allowed,
                         std::span<const packet::TunCidr> outer_hosts,
                         masque::ConnectIpScope const& scope) -> std::optional<SnapshotResult> {
        SnapshotResult out{};
        out.config.interface_name = std::string(ifname);
        out.config.mtu = mtu;
        for (auto const& entry : addresses) {
            if (masque::address_rejection(entry)) continue;
            packet::TunCidr addr{entry.version, entry.address, entry.prefix_length};
            if (out.addresses.size() >= 16 || !valid_endpoint_ip(addr.family, addr.address)) return {};
            out.addresses.push_back(addr);
            out.config.addresses.push_back(format_cidr(addr));
        }
        for (auto const& local : allowed) {
            if (std::ranges::none_of(out.addresses, [&](auto const& a) { return a.family == local.family; })) continue;
            for (auto const& remote : advertised) {
                if (local.family != remote.version ||
                    (scope.protocol && remote.protocol && *scope.protocol != remote.protocol)) continue;
                auto first = std::max(local.address, remote.first);
                auto last = std::min(last_address(local), remote.last);
                if (scope.kind == masque::IpTargetKind::prefix) {
                    if (scope.prefix.version != local.family) continue;
                    first = std::max(first, scope.prefix.address);
                    last = std::min(last, last_address({scope.prefix.version, scope.prefix.address, scope.prefix.prefix_length}));
                }
                if (first <= last && !append_range(out.routes, local.family, first, last)) return {};
            }
        }
        for (auto const& r : out.routes) out.config.include_routes.push_back(format_cidr(r));
        for (auto const& h : outer_hosts) out.config.exclude_routes.push_back(format_cidr(h));
        return out;
    }

    inline auto permitted(masque::IpPacketView view, SnapshotResult const& snap,
                          std::span<const masque::RouteEntry> routes,
                          masque::ConnectIpScope const& scope, bool inbound) noexcept -> bool {
        if (view.fragmented || view.routed || view.source_override || !view.hop_limit) return false;
        if (!masque::ip_matches_scope(view, scope_view(scope),
                inbound ? masque::IpScopeSide::source : masque::IpScopeSide::destination)) return false;
        if (inbound) std::swap(view.source, view.destination);
        auto const& remote = view.destination;
        if (!valid_endpoint_ip(view.version, remote)) return false;
        auto const width = masque::ip_address_bytes(view.version);
        if (std::ranges::none_of(snap.addresses, [&](auto const& addr) {
                return addr.family == view.version && addr.address == view.source;
            })) return false;
        return std::ranges::any_of(snap.routes, [&](auto const& route) {
            return route_contains(route, {view.version, view.destination, static_cast<std::uint8_t>(width * 8)});
        }) && masque::ip_destination_advertised(view, routes);
    }

    inline auto packet_too_big(masque::IpPacketView const& original, std::uint16_t mtu,
                               std::span<std::uint8_t, 1280> buffer) noexcept -> std::span<std::uint8_t const> {
        bool v6 = original.version == 6;
        if (original.protocol == (v6 ? 58 : 1)) return {};
        if (!v6 && !(original.packet[6] & 0x40)) return {};
        auto header = v6 ? 40u : 20u;
        auto size = std::min<std::size_t>((v6 ? 1280 : 576) - header - 8, original.packet.size()) + header + 8;
        auto bytes = buffer.first(size);
        std::ranges::fill(bytes.first(header + 8), 0);
        std::ranges::copy(original.packet.first(size - header - 8), bytes.begin() + header + 8);
        auto write16 = [](std::span<std::uint8_t> dst, std::size_t off, std::uint16_t val) {
            dst[off] = static_cast<std::uint8_t>(val >> 8);
            dst[off + 1] = static_cast<std::uint8_t>(val);
        };
        if (v6) {
            bytes[0] = 0x60;
            write16(bytes, 4, static_cast<std::uint16_t>(size - header));
            bytes[6] = 58; bytes[7] = 64;
            std::ranges::copy(original.destination, bytes.begin() + 8);
            std::ranges::copy(original.source, bytes.begin() + 24);
        } else {
            bytes[0] = 0x45;
            write16(bytes, 2, static_cast<std::uint16_t>(size));
            bytes[8] = 64; bytes[9] = 1;
            std::copy_n(original.destination.begin(), 4, bytes.begin() + 12);
            std::copy_n(original.source.begin(), 4, bytes.begin() + 16);
            write16(bytes, 10, packet::internet_checksum(bytes.first(header)));
        }
        auto icmp = bytes.subspan(header);
        icmp[0] = v6 ? 2 : 3;
        icmp[1] = v6 ? 0 : 4;
        write16(icmp, 6, mtu);
        auto checksum = packet::internet_checksum(icmp);
        if (v6) {
            auto address_sum = static_cast<std::uint16_t>(~packet::internet_checksum(bytes.subspan(8, 32)));
            std::uint32_t sum = static_cast<std::uint16_t>(~checksum) + address_sum + icmp.size() + 58;
            while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
            checksum = static_cast<std::uint16_t>(~sum);
        }
        write16(icmp, 2, checksum);
        return bytes;
    }
}
