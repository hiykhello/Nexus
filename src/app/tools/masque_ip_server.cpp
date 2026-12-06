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
            if (route && slash == text.npos) return {};
            auto ip = platform::parse_ip_address(text.substr(0, slash));
            if (!ip) return {};
            unsigned bits = ip->size * 8u;
            if (slash != text.npos) {
                auto ps = text.substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) return {};
                if (!route && !bits) return {};
                if (route) {
                    std::size_t full = bits / 8u, rem = bits % 8u;
                    if (rem != 0 && (ip->bytes[full] & static_cast<std::uint8_t>((1u << (8u - rem)) - 1u)) != 0) return {};
                    for (std::size_t i = full + (rem != 0 ? 1u : 0u); i < ip->size; ++i)
                        if (ip->bytes[i] != 0) return {};
                }
            }
            packet::TunCidr out{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), ip->bytes, static_cast<std::uint8_t>(bits)};
            if (out.family == 4) std::fill(out.address.begin() + 4, out.address.end(), 0);
            if (!route && !valid_ip_host(out.family, out.address)) return {};
            return out;
        }

        auto format_host(packet::TunCidr const& c) -> std::string {
            auto ip = platform::format_ip_address(std::span(c.address).first(c.family == 4 ? 4u : 16u));
            return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
        }

        auto route_last(packet::TunCidr p) noexcept -> std::array<std::uint8_t, 16> {
            std::size_t bytes = p.family == 4 ? 4u : 16u;
            for (unsigned bit = p.prefix; bit < bytes * 8u; ++bit)
                p.address[bit / 8u] |= static_cast<std::uint8_t>(128u >> (bit % 8u));
            return p.address;
        }

        auto append_range_cidrs(std::vector<std::string>& out, std::uint8_t fam,
                                std::array<std::uint8_t, 16> first, std::array<std::uint8_t, 16> const& last) -> bool {
            std::size_t width = fam == 4 ? 4u : 16u;
            while (first <= last) {
                packet::TunCidr c{fam, first, static_cast<std::uint8_t>(width * 8u)};
                while (c.prefix > 0) {
                    auto wider = c;
                    --wider.prefix;
                    if (first[wider.prefix / 8u] & (128u >> (wider.prefix % 8u))) break;
                    if (route_last(wider) > last) break;
                    c = wider;
                }
                if (out.size() >= 64) return false;
                out.push_back(format_host(c));
                first = route_last(c);
                if (first == last) break;
                for (auto i = width; i && ++first[i - 1] == 0; --i) {}
            }
            return true;
        }

        class SystemIpServerPort {
            packet::EndpointTunConfig cfg_;
            std::vector<masque::AddressEntry> assigned_;
            std::vector<masque::RouteEntry> routes_;
            std::unique_ptr<packet::EndpointTunPort> tun_;
            mutable std::mutex dev_mu_;
            std::string live_device_name_;
            std::mutex wake_mu_;
            std::condition_variable wake_done_cv_;
            void (*wake_fn_)(void*) noexcept = nullptr;
            void* wake_ctx_ = nullptr;
            std::size_t wake_active_ = 0;
            std::jthread wait_thread_;
            bool cleanup_failed_ = false;

            auto stop_waiter() noexcept -> void {
                if (wait_thread_.joinable()) {
                    wait_thread_.request_stop();
                    if (tun_) tun_->wake();
                    wait_thread_.join();
                }
                wait_thread_ = {};
            }
            auto fire_wake() noexcept -> void {
                void (*fn)(void*) noexcept = nullptr;
                void* ctx = nullptr;
                {
                    std::lock_guard lk(wake_mu_);
                    fn = wake_fn_; ctx = wake_ctx_;
                    if (!fn) return;
                    ++wake_active_;
                }
                fn(ctx);
                {
                    std::lock_guard lk(wake_mu_);
                    if (--wake_active_ == 0) wake_done_cv_.notify_all();
                }
            }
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
                    { std::lock_guard lk(dev_mu_); live_device_name_ = std::string(tun_->device_name()); }
                    wait_thread_ = std::jthread([this](std::stop_token st) noexcept {
                        while (!st.stop_requested()) {
                            auto r = tun_->wait_readable(std::chrono::milliseconds(250));
                            if (r == packet::EndpointTunWaitResult::readable) fire_wake();
                            else if (r == packet::EndpointTunWaitResult::error) break;
                        }
                    });
                    return true;
                } catch (...) {
                    close();
                    return false;
                }
            }
            auto close() noexcept -> void {
                stop_waiter();
                { std::lock_guard lk(dev_mu_); live_device_name_.clear(); }
                if (tun_) {
                    bool ok = tun_->healthy();
                    tun_->close();
                    ok = ok && tun_->drained();
                    cleanup_failed_ |= !ok;
                    tun_.reset();
                }
            }
            auto healthy() const noexcept -> bool { return !cleanup_failed_ && (!tun_ || tun_->healthy()); }
            static auto recoverable_io_error(std::error_code ec) noexcept -> bool {
                return ec == std::errc::resource_unavailable_try_again ||
                    ec == std::errc::operation_would_block ||
                    ec == std::errc::no_buffer_space ||
                    ec == std::errc::not_enough_memory ||
                    ec == std::errc::interrupted;
            }
            auto read(std::span<std::uint8_t> bytes) noexcept -> std::optional<std::size_t> {
                if (!tun_) return {};
                auto rd = tun_->read_packet(bytes);
                if (!rd) return recoverable_io_error(rd.error()) ? std::optional<std::size_t>{0} : std::nullopt;
                return rd->value_or(0);
            }
            auto write(std::span<std::uint8_t const> bytes) noexcept -> masque::IpServerWrite {
                if (!tun_) return masque::IpServerWrite::failed;
                auto wr = tun_->write_packet(bytes);
                if (wr) return masque::IpServerWrite::sent;
                if (recoverable_io_error(wr.error()))
                    return masque::IpServerWrite::blocked;
                return masque::IpServerWrite::failed;
            }
            auto addresses() const noexcept -> std::span<masque::AddressEntry const> { return assigned_; }
            auto routes() const noexcept -> std::span<masque::RouteEntry const> { return routes_; }
            auto device_name() const -> std::string { std::lock_guard lk(dev_mu_); return live_device_name_; }
            auto set_wake(void(*fn)(void*) noexcept, void* ctx) noexcept -> void {
                std::unique_lock lk(wake_mu_);
                wake_fn_ = fn; wake_ctx_ = ctx;
                if (!fn) wake_done_cv_.wait(lk, [&] { return wake_active_ == 0; });
            }
        };
    }

    auto make_ip_server_port(config::MasqueIpInbound const& options, config::MasqueInbound const& server, std::uint16_t mtu)
        -> std::expected<masque::IpServerPort, std::string> {
        if (!packet::valid_endpoint_tun_name(options.interface) || options.interface.empty())
            return std::unexpected("invalid CONNECT-IP server interface-name");
        if (mtu != masque::ip_server_mtu)
            return std::unexpected("invalid CONNECT-IP server MTU (must be 1280)");
        packet::EndpointTunConfig tun_cfg{
            .interface_name = options.interface,
            .mtu = mtu,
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
            if (!client || packet::mask_tun_cidr(*client) != *client ||
                std::ranges::find(assigned, client->family, &masque::AddressEntry::version) != assigned.end() ||
                std::ranges::count(local, client->family, &packet::TunCidr::family) != 1 ||
                std::ranges::any_of(local, [&](auto const& l) { return l.family == client->family && l.address == client->address; }) ||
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
            if (routes.size() >= 16) return std::unexpected("CONNECT-IP server allows at most 16 allowed routes");
            routes.push_back({prefix->family, 0, prefix->address, route_last(*prefix)});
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
        ip_cfg.local_addresses = ep.addresses;
        ip_cfg.client_addresses = ep.client_addresses;
        if (!ep.advertise_routes.empty() && !ep.allow_ips.empty()) {
            std::vector<packet::TunCidr> adv, allow;
            for (auto const& t : ep.advertise_routes) {
                auto p = parse_host_or_cidr(t, true);
                if (!p) return std::unexpected("invalid MASQUE server advertise-routes CIDR: " + t);
                adv.push_back(*p);
            }
            for (auto const& t : ep.allow_ips) {
                auto p = parse_host_or_cidr(t, true);
                if (!p) return std::unexpected("invalid MASQUE server allow-ip CIDR: " + t);
                allow.push_back(*p);
            }
            for (auto const& ra : adv) {
                for (auto const& rb : allow) {
                    if (ra.family != rb.family) continue;
                    auto first = std::max(ra.address, rb.address);
                    auto last = std::min(route_last(ra), route_last(rb));
                    if (first <= last && !append_range_cidrs(ip_cfg.allowed_routes, ra.family, first, last))
                        return std::unexpected("MASQUE server route intersection exceeds capacity");
                }
            }
            if (ip_cfg.allowed_routes.empty())
                return std::unexpected("MASQUE server advertise-routes and allow-ip have no overlapping prefixes");
        } else if (!ep.allow_ips.empty()) {
            ip_cfg.allowed_routes = ep.allow_ips;
        } else if (!ep.advertise_routes.empty()) {
            ip_cfg.allowed_routes = ep.advertise_routes;
        } else {
            for (auto const& a : ep.addresses) {
                auto parsed = parse_host_or_cidr(a, false);
                if (!parsed) continue;
                std::uint8_t full = parsed->family == 4 ? 32 : 128;
                if (parsed->prefix < full) {
                    auto net = *parsed;
                    std::size_t width = net.family == 4 ? 4u : 16u;
                    for (unsigned b = net.prefix; b < width * 8u; ++b)
                        net.address[b / 8u] &= static_cast<std::uint8_t>(~(0x80u >> (b % 8u)));
                    ip_cfg.allowed_routes.push_back(format_host(net));
                }
            }
        }
        config::MasqueInbound srv{};
        srv.listen_host = ep.listen_host;
        srv.listen_address = ep.listen_address;
        return make_ip_server_port(ip_cfg, srv, ep.l3.mtu);
    }
}
