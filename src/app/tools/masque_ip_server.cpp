// Cross-platform CONNECT-IP system TUN server port backed by EndpointSystemTunDevice.
module cli.masque_ip_server;
import std;
import proxy.v4;
import config;
import masque.ip_control;
import masque.ip_server;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;

namespace cli::masque_enabled {
    namespace {
        auto valid_ip_host(std::uint8_t family, std::array<std::uint8_t, 16> const& b) noexcept -> bool {
            if (family == 4) return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
            bool zero = std::ranges::all_of(b, [](auto x) { return !x; });
            bool lo = std::ranges::all_of(std::span(b).first<15>(), [](auto x) { return !x; }) && b[15] == 1;
            bool map = std::ranges::all_of(std::span(b).first<10>(), [](auto x) { return !x; }) && b[10] == 255 && b[11] == 255;
            return !zero && !lo && !map && b[0] != 255 && !(b[0] == 254 && (b[1] & 192) == 128);
        }

        auto parse_host_or_cidr(std::string_view text, bool route) noexcept -> std::optional<packet::TunCidr> {
            auto slash = text.find('/');
            if (route != (slash != text.npos)) return {};
            auto ip = platform::parse_ip_address(text.substr(0, slash));
            if (!ip) return {};
            unsigned bits = ip->size * 8u;
            if (route) {
                auto ps = text.substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (ec != std::errc{} || end != ps.data() + ps.size() || !bits || bits > ip->size * 8u) return {};
            }
            packet::TunCidr out{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), ip->bytes, static_cast<std::uint8_t>(bits)};
            if (out.family == 4) std::fill(out.address.begin() + 4, out.address.end(), 0);
            if (!route && !valid_ip_host(out.family, out.address)) return {};
            return out;
        }

        auto format_host(packet::TunCidr const& c) -> std::string {
            auto ip = platform::IpAddress::from_bytes(std::span(c.address).first(c.family == 4 ? 4u : 16u));
            return ip ? ip->to_string() + "/" + std::to_string(c.prefix) : std::string{};
        }

        class SystemIpServerPort {
            packet::EndpointTunConfig cfg_;
            std::vector<masque::AddressEntry> assigned_;
            std::vector<masque::RouteEntry> routes_;
            std::unique_ptr<packet::EndpointTunPort> tun_;
            bool cleanup_failed_ = false;
        public:
            SystemIpServerPort(packet::EndpointTunConfig cfg, std::vector<masque::AddressEntry> assigned,
                               std::vector<masque::RouteEntry> routes)
                : cfg_(std::move(cfg)), assigned_(std::move(assigned)), routes_(std::move(routes)) {}
            ~SystemIpServerPort() { close(); }

            auto open() noexcept -> bool {
                if (tun_ || cleanup_failed_) return false;
                try {
                    auto dev = packet::EndpointSystemTunDevice::open(cfg_);
                    if (!dev) return false;
                    tun_ = std::move(*dev);
                    return true;
                } catch (...) {
                    close();
                    return false;
                }
            }
            auto close() noexcept -> void {
                if (tun_) {
                    bool ok = tun_->healthy();
                    tun_->close();
                    cleanup_failed_ |= !ok;
                    tun_.reset();
                }
            }
            auto healthy() const noexcept -> bool { return !cleanup_failed_ && (!tun_ || tun_->healthy()); }
            auto read(std::span<std::uint8_t> bytes) noexcept -> std::optional<std::size_t> {
                if (!tun_) return {};
                auto rd = tun_->read_packet(bytes);
                if (!rd) return {};
                return rd->value_or(0);
            }
            auto write(std::span<std::uint8_t const> bytes) noexcept -> masque::IpServerWrite {
                if (!tun_) return masque::IpServerWrite::failed;
                auto wr = tun_->write_packet(bytes);
                if (wr) return masque::IpServerWrite::sent;
                if (wr.error() == std::errc::resource_unavailable_try_again || wr.error() == std::errc::interrupted)
                    return masque::IpServerWrite::blocked;
                return masque::IpServerWrite::failed;
            }
            auto addresses() const noexcept -> std::span<masque::AddressEntry const> { return assigned_; }
            auto routes() const noexcept -> std::span<masque::RouteEntry const> { return routes_; }
        };
    }

    auto make_ip_server_port(config::MasqueIpInbound const& options, config::MasqueInbound const& server)
        -> std::expected<masque::IpServerPort, std::string> {
        if (!packet::valid_endpoint_tun_name(options.interface) || options.interface.empty())
            return std::unexpected("invalid CONNECT-IP server interface-name");
        packet::EndpointTunConfig tun_cfg{
            .interface_name = options.interface,
            .mtu = masque::ip_server_mtu,
        };
        std::vector<packet::TunCidr> local;
        std::vector<masque::AddressEntry> assigned;
        std::vector<masque::RouteEntry> routes;
        for (auto const& text : options.local_addresses) {
            if (local.size() >= 16) return std::unexpected("too many CONNECT-IP local-addresses");
            auto addr = parse_host_or_cidr(text, false);
            if (!addr || (addr->family == (server.listen_host.contains(':') ? 6 : 4) && addr->address == server.listen_address))
                return std::unexpected("invalid CONNECT-IP local-address");
            local.push_back(*addr);
            tun_cfg.addresses.push_back(format_host(*addr));
        }
        for (auto const& text : options.client_addresses) {
            if (tun_cfg.include_routes.size() >= 64) return std::unexpected("too many CONNECT-IP client-addresses");
            auto client = parse_host_or_cidr(text, false);
            if (!client || std::ranges::find(assigned, client->family, &masque::AddressEntry::version) != assigned.end() ||
                std::ranges::count(local, client->family, &packet::TunCidr::family) != 1 ||
                std::ranges::find(local, *client) != local.end() ||
                (client->family == (server.listen_host.contains(':') ? 6 : 4) && client->address == server.listen_address))
                return std::unexpected("invalid or unpaired CONNECT-IP client-address");
            tun_cfg.include_routes.push_back(format_host(*client));
            assigned.push_back({0, client->family, client->prefix, client->address});
        }
        std::array<bool, 2> route_family{};
        for (auto const& text : options.allowed_routes) {
            auto prefix = parse_host_or_cidr(text, true);
            if (!prefix || std::ranges::find(assigned, prefix->family, &masque::AddressEntry::version) == assigned.end())
                return std::unexpected("CONNECT-IP allow-ip requires a numeric network with an assigned client address family");
            auto const size = masque::ip_address_bytes(prefix->family);
            auto last = prefix->address;
            for (unsigned bit = prefix->prefix; bit < size * 8u; ++bit)
                last[bit / 8u] |= static_cast<std::uint8_t>(128u >> (bit % 8u));
            routes.push_back({prefix->family, 0, prefix->address, last});
            route_family[prefix->family == 6] = true;
        }
        if (local.empty() || assigned.empty() ||
            !packet::build_endpoint_tun_route_plan(tun_cfg) ||
            std::ranges::any_of(assigned, [&](auto const& entry) { return !route_family[entry.version == 6]; }))
            return std::unexpected("invalid CONNECT-IP server network");
        return pro::make_proxy<masque::IpServerPortFacade, SystemIpServerPort>(
            std::move(tun_cfg), std::move(assigned), std::move(routes));
    }

    auto make_system_endpoint_ip_server_port(config::MasqueServerEndpoint const& ep)
        -> std::expected<masque::IpServerPort, std::string> {
        config::MasqueIpInbound ip_cfg{};
        ip_cfg.interface = ep.l3.interface_name.empty() ? "masques0" : ep.l3.interface_name;
        auto strip_slash = [](std::string_view text) -> std::string {
            auto pos = text.find('/');
            return std::string(pos == std::string_view::npos ? text : text.substr(0, pos));
        };
        for (auto const& a : ep.addresses) ip_cfg.local_addresses.push_back(strip_slash(a));
        for (auto const& c : ep.client_addresses) ip_cfg.client_addresses.push_back(strip_slash(c));
        ip_cfg.allowed_routes = !ep.allow_ips.empty() ? ep.allow_ips : ep.advertise_routes;
        config::MasqueInbound srv{};
        srv.listen_host = ep.listen_host;
        srv.listen_address = ep.listen_address;
        return make_ip_server_port(ip_cfg, srv);
    }
}
