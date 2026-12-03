module cli.masque_ip_server;
import std;
import proxy.v4;
import config;
import functional;
import masque.ip_control;
import masque.ip_packet;
import masque.ip_server;
import platform.ip_address;

namespace cli::masque_enabled {
    namespace {
        struct ParsedCidr {
            std::uint8_t family = 0; // 4 or 6
            std::array<std::uint8_t, 16> bytes{};
            std::uint8_t prefix = 0;
            bool has_slash = false;
        };

        auto parse_cidr(std::string_view text) noexcept -> std::optional<ParsedCidr> {
            auto slash = text.find('/');
            auto ip = platform::parse_ip_address(text.substr(0, slash));
            if (!ip) return std::nullopt;
            unsigned bits = ip->size * 8u;
            if (slash != std::string_view::npos) {
                auto ps = text.substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) return std::nullopt;
            }
            return ParsedCidr{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), ip->bytes,
                              static_cast<std::uint8_t>(bits), slash != std::string_view::npos};
        }

        auto network_first(ParsedCidr const& c) noexcept -> std::array<std::uint8_t, 16> {
            auto out = c.bytes;
            auto width = c.family == 4 ? 4u : 16u;
            for (unsigned b = c.prefix; b < width * 8u; ++b)
                out[b / 8u] &= static_cast<std::uint8_t>(~(0x80u >> (b % 8u)));
            return out;
        }

        auto network_last(ParsedCidr const& c) noexcept -> std::array<std::uint8_t, 16> {
            auto out = network_first(c);
            auto width = c.family == 4 ? 4u : 16u;
            for (unsigned b = c.prefix; b < width * 8u; ++b)
                out[b / 8u] |= static_cast<std::uint8_t>(0x80u >> (b % 8u));
            return out;
        }

        auto increment_ip(std::array<std::uint8_t, 16>& addr, std::uint8_t family) noexcept -> bool {
            std::size_t width = family == 4 ? 4u : 16u;
            for (std::size_t i = width; i > 0; --i) {
                if (++addr[i - 1] != 0) return true;
            }
            return false;
        }

        auto parse_route_entry(std::string_view text) noexcept -> std::optional<masque::RouteEntry> {
            auto c = parse_cidr(text);
            if (!c || !c->has_slash) return std::nullopt;
            auto first = network_first(*c);
            if (first != c->bytes) return std::nullopt;
            return masque::RouteEntry{c->family, 0, first, network_last(*c)};
        }

        auto intersect_routes(std::span<masque::RouteEntry const> a, std::span<masque::RouteEntry const> b)
            -> std::vector<masque::RouteEntry> {
            std::vector<masque::RouteEntry> out;
            for (auto const& ra : a) {
                for (auto const& rb : b) {
                    if (ra.version != rb.version) continue;
                    auto first = std::max(ra.first, rb.first);
                    auto last = std::min(ra.last, rb.last);
                    if (last < first) continue;
                    if (out.size() < 16) out.push_back({ra.version, 0, first, last});
                }
            }
            return out;
        }

        auto ip_checksum(std::span<std::uint8_t const> data) noexcept -> std::uint16_t {
            std::uint32_t sum = 0;
            for (std::size_t i = 0; i + 1 < data.size(); i += 2)
                sum += static_cast<std::uint32_t>((data[i] << 8u) | data[i + 1]);
            if (data.size() & 1u) sum += static_cast<std::uint32_t>(data.back() << 8u);
            while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
            return static_cast<std::uint16_t>(~sum);
        }

        auto try_icmpv4_echo_reply(std::span<std::uint8_t const> pkt,
            std::span<ParsedCidr const> server_addrs) -> std::optional<std::vector<std::uint8_t>> {
            if (pkt.size() < 28 || (pkt[0] >> 4u) != 4) return std::nullopt;
            std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            if (ihl < 20 || pkt.size() < ihl + 8 || pkt[9] != 1) return std::nullopt;
            if (pkt[ihl] != 8 || pkt[ihl + 1] != 0) return std::nullopt; // ICMP Echo Request
            bool for_server = server_addrs.empty() || std::ranges::any_of(server_addrs, [&](ParsedCidr const& s) {
                return s.family == 4 && std::ranges::equal(std::span(s.bytes).first<4>(), pkt.subspan(16, 4));
            });
            if (!for_server) return std::nullopt;
            std::vector<std::uint8_t> reply(pkt.begin(), pkt.end());
            for (std::size_t i = 0; i < 4; ++i) std::swap(reply[12 + i], reply[16 + i]);
            reply[8] = 64; // TTL
            reply[10] = reply[11] = 0;
            auto hsum = ip_checksum(std::span(reply).first(ihl));
            reply[10] = static_cast<std::uint8_t>(hsum >> 8u);
            reply[11] = static_cast<std::uint8_t>(hsum & 0xffu);
            reply[ihl] = 0; // ICMP Echo Reply
            reply[ihl + 2] = reply[ihl + 3] = 0;
            auto isum = ip_checksum(std::span(reply).subspan(ihl));
            reply[ihl + 2] = static_cast<std::uint8_t>(isum >> 8u);
            reply[ihl + 3] = static_cast<std::uint8_t>(isum & 0xffu);
            return reply;
        }

        class IpLeasePool {
            struct Slot {
                masque::AddressEntry entry;
                bool in_use = false;
            };
            std::vector<Slot> v4_;
            std::vector<Slot> v6_;
            std::size_t cursor_v4_ = 0;
            std::size_t cursor_v6_ = 0;

            static auto is_excluded(std::uint8_t family, std::array<std::uint8_t, 16> const& ip,
                std::span<ParsedCidr const> server_addrs, std::uint8_t listen_family,
                std::array<std::uint8_t, 16> const& listen_addr) noexcept -> bool {
                std::size_t width = family == 4 ? 4u : 16u;
                if (family == listen_family &&
                    std::ranges::equal(std::span(ip).first(width), std::span(listen_addr).first(width)))
                    return true;
                return std::ranges::any_of(server_addrs, [&](auto const& s) {
                    return s.family == family &&
                           std::ranges::equal(std::span(ip).first(width), std::span(s.bytes).first(width));
                });
            }

            auto add_candidate(ParsedCidr const& c, std::span<ParsedCidr const> server_addrs,
                std::uint8_t listen_family, std::array<std::uint8_t, 16> const& listen_addr) -> void {
                auto& dst = c.family == 4 ? v4_ : v6_;
                std::uint8_t full = c.family == 4 ? 32 : 128;
                auto push_unique = [&](std::array<std::uint8_t, 16> const& addr) {
                    if (dst.size() >= 256 || is_excluded(c.family, addr, server_addrs, listen_family, listen_addr)) return;
                    if (std::ranges::any_of(dst, [&](auto const& s) { return s.entry.address == addr; })) return;
                    dst.push_back({masque::AddressEntry{0, c.family, full, addr}, false});
                };
                if (!c.has_slash || c.prefix == full) {
                    push_unique(c.bytes);
                    return;
                }
                auto cur = network_first(c);
                auto last = network_last(c);
                bool skip_bcast = (c.family == 4 && c.prefix <= 30);
                // Skip network address (.0 / ::0)
                if (!increment_ip(cur, c.family)) return;
                for (std::size_t guard = 0; guard < 512 && cur <= last && dst.size() < 256; ++guard) {
                    if (skip_bcast && cur == last) break;
                    push_unique(cur);
                    if (cur == last || !increment_ip(cur, c.family)) break;
                }
            }

        public:
            auto init(config::MasqueServerEndpoint const& ep, std::span<ParsedCidr const> server_addrs)
                -> std::expected<void, std::string> {
                std::uint8_t listen_family = ep.listen_ipv6 ? 6 : 4;
                if (!ep.client_addresses.empty()) {
                    for (auto const& text : ep.client_addresses) {
                        auto c = parse_cidr(text);
                        if (!c) return std::unexpected("invalid MASQUE server client-address: " + text);
                        add_candidate(*c, server_addrs, listen_family, ep.listen_address);
                    }
                } else {
                    for (auto const& s : server_addrs) {
                        std::uint8_t full = s.family == 4 ? 32 : 128;
                        if (s.has_slash && s.prefix < full)
                            add_candidate(s, server_addrs, listen_family, ep.listen_address);
                    }
                }
                if (v4_.empty() && v6_.empty())
                    return std::unexpected("MASQUE server endpoint IP lease pool is empty (configure client-address or subnet address)");
                return {};
            }

            [[nodiscard]] auto has_family(std::uint8_t family) const noexcept -> bool {
                return family == 4 ? !v4_.empty() : !v6_.empty();
            }

            auto acquire() -> std::vector<masque::AddressEntry> {
                std::vector<masque::AddressEntry> out;
                auto pick = [](std::vector<Slot>& slots, std::size_t& cursor) -> std::optional<masque::AddressEntry> {
                    if (slots.empty()) return std::nullopt;
                    for (std::size_t i = 0; i < slots.size(); ++i) {
                        std::size_t idx = (cursor + i) % slots.size();
                        if (!slots[idx].in_use) {
                            slots[idx].in_use = true;
                            cursor = (idx + 1) % slots.size();
                            return slots[idx].entry;
                        }
                    }
                    return std::nullopt;
                };
                if (auto a4 = pick(v4_, cursor_v4_)) out.push_back(*a4);
                if (auto a6 = pick(v6_, cursor_v6_)) out.push_back(*a6);
                return out;
            }

            auto release(std::span<masque::AddressEntry const> leased) noexcept -> void {
                for (auto const& a : leased) {
                    auto& slots = a.version == 4 ? v4_ : v6_;
                    for (auto& s : slots) {
                        if (s.entry.address == a.address) {
                            s.in_use = false;
                            break;
                        }
                    }
                }
            }
        };

        class UserspaceIpServerPort {
            IpLeasePool pool_;
            std::vector<ParsedCidr> server_addrs_;
            std::vector<masque::RouteEntry> routes_;
            std::vector<masque::AddressEntry> leased_;
            std::deque<std::vector<std::uint8_t>> rx_queue_;
            std::shared_ptr<MasqueUserspacePortHooks> hooks_;
            bool open_ = false;
            std::size_t max_queue_ = 64;

        public:
            UserspaceIpServerPort(IpLeasePool pool, std::vector<ParsedCidr> server_addrs,
                std::vector<masque::RouteEntry> routes, std::shared_ptr<MasqueUserspacePortHooks> hooks)
                : pool_(std::move(pool)), server_addrs_(std::move(server_addrs)),
                  routes_(std::move(routes)), hooks_(std::move(hooks)) {
                leased_ = pool_.acquire();
            }

            ~UserspaceIpServerPort() { close(); }

            auto open() noexcept -> bool {
                if (open_) return false;
                try {
                    if (leased_.empty()) leased_ = pool_.acquire();
                    if (leased_.empty()) return false;
                    open_ = true;
                    if (hooks_) {
                        hooks_->leases_acquired.fetch_add(1, std::memory_order_relaxed);
                        std::lock_guard lock(hooks_->mu);
                        hooks_->last_leased = leased_;
                        hooks_->last_routes = routes_;
                    }
                    return true;
                } catch (...) {
                    return false;
                }
            }

            auto close() noexcept -> void {
                if (!open_) return;
                open_ = false;
                rx_queue_.clear();
                pool_.release(leased_);
                leased_.clear();
                if (hooks_) {
                    try {
                        std::lock_guard lock(hooks_->mu);
                        hooks_->leases_released.fetch_add(1, std::memory_order_release);
                    } catch (...) {
                        hooks_->leases_released.fetch_add(1, std::memory_order_release);
                    }
                    hooks_->cv.notify_all();
                }
                try { leased_ = pool_.acquire(); } catch (...) {}
            }

            auto healthy() const noexcept -> bool { return true; }

            auto read(std::span<std::uint8_t> bytes) noexcept -> std::optional<std::size_t> {
                if (!open_) return std::nullopt;
                if (rx_queue_.empty()) return std::size_t{0};
                auto& front = rx_queue_.front();
                if (front.size() > bytes.size()) {
                    rx_queue_.pop_front();
                    return std::size_t{0};
                }
                std::size_t n = front.size();
                std::ranges::copy(front, bytes.begin());
                rx_queue_.pop_front();
                if (hooks_) hooks_->packets_out.fetch_add(1, std::memory_order_relaxed);
                return n;
            }

            auto write(std::span<std::uint8_t const> bytes) noexcept -> masque::IpServerWrite {
                if (!open_) return masque::IpServerWrite::failed;
                if (hooks_) hooks_->packets_in.fetch_add(1, std::memory_order_relaxed);
                try {
                    auto enqueue = [&](std::span<std::uint8_t const> reply) {
                        if (rx_queue_.size() < max_queue_ && !reply.empty() && reply.size() <= masque::ip_server_mtu)
                            rx_queue_.emplace_back(reply.begin(), reply.end());
                    };
                    bool handled = false;
                    if (hooks_) {
                        std::lock_guard lock(hooks_->mu);
                        if (hooks_->on_packet) {
                            hooks_->on_packet(bytes, functional::function_ref<void(std::span<std::uint8_t const>)>{enqueue});
                            handled = true;
                        }
                    }
                    if (!handled) {
                        if (auto reply = try_icmpv4_echo_reply(bytes, server_addrs_)) enqueue(*reply);
                    }
                    return masque::IpServerWrite::sent;
                } catch (...) {
                    return masque::IpServerWrite::failed;
                }
            }

            auto addresses() const noexcept -> std::span<masque::AddressEntry const> { return leased_; }
            auto routes() const noexcept -> std::span<masque::RouteEntry const> { return routes_; }
            auto device_name() const -> std::string { return {}; }
            auto set_wake(void(*)(void*) noexcept, void*) noexcept -> void {}
        };
    }

    auto make_userspace_ip_server_port(config::MasqueServerEndpoint const& ep,
        std::shared_ptr<MasqueUserspacePortHooks> hooks) -> std::expected<masque::IpServerPort, std::string> {
        std::vector<ParsedCidr> server_addrs;
        for (auto const& text : ep.addresses) {
            auto c = parse_cidr(text);
            if (!c) return std::unexpected("invalid MASQUE server address: " + text);
            server_addrs.push_back(*c);
        }
        IpLeasePool pool;
        if (auto ok = pool.init(ep, server_addrs); !ok) return std::unexpected(ok.error());
        std::vector<masque::RouteEntry> adv, allow;
        for (auto const& text : ep.advertise_routes) {
            auto r = parse_route_entry(text);
            if (!r) return std::unexpected("invalid MASQUE server advertise-routes CIDR: " + text);
            adv.push_back(*r);
        }
        for (auto const& text : ep.allow_ips) {
            auto r = parse_route_entry(text);
            if (!r) return std::unexpected("invalid MASQUE server allow-ip CIDR: " + text);
            allow.push_back(*r);
        }
        std::vector<masque::RouteEntry> routes;
        if (!adv.empty() && !allow.empty()) {
            routes = intersect_routes(adv, allow);
            if (routes.empty())
                return std::unexpected("MASQUE server advertise-routes and allow-ip have no overlapping prefixes");
        } else if (!adv.empty()) {
            routes = std::move(adv);
        } else if (!allow.empty()) {
            routes = std::move(allow);
        } else {
            for (auto const& s : server_addrs) {
                std::uint8_t full = s.family == 4 ? 32 : 128;
                if (s.has_slash && s.prefix < full)
                    routes.push_back({s.family, 0, network_first(s), network_last(s)});
            }
        }
        std::erase_if(routes, [&](auto const& r) { return !pool.has_family(r.version); });
        if (routes.empty())
            return std::unexpected("MASQUE server endpoint requires advertise-routes or allow-ip matching leased address family");
        if (routes.size() > 16)
            return std::unexpected("MASQUE server endpoint exceeds maximum of 16 routes");
        return pro::make_proxy<masque::IpServerPortFacade, UserspaceIpServerPort>(
            std::move(pool), std::move(server_addrs), std::move(routes), std::move(hooks));
    }

    auto make_endpoint_ip_server_port(config::MasqueServerEndpoint const& ep,
        std::shared_ptr<MasqueUserspacePortHooks> hooks) -> std::expected<masque::IpServerPort, std::string> {
        if (ep.l3.system) return make_system_endpoint_ip_server_port(ep);
        return make_userspace_ip_server_port(ep, std::move(hooks));
    }
}
