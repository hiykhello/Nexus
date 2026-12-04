// Cross-platform CONNECT-IP system TUN route & packet filtering policy.
module;
#include <boost/capy/ex/async_event.hpp>
export module cli.masque_tun_policy;
import std;
import capy;
import corosio;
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
        return packet::parse_tun_cidr(text, true);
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
        auto ip = platform::format_ip_address(std::span(c.address).first(c.family == 4 ? 4u : 16u));
        return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
    }

    inline auto append_range(std::vector<packet::TunCidr>& routes, std::uint8_t family, Ip first, Ip const& last) noexcept -> bool {
        std::size_t const width = family == 4 ? 4u : 16u;
        while (first <= last) {
            packet::TunCidr route{family, first, static_cast<std::uint8_t>(width * 8u)};
            while (route.prefix > 0) {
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

    struct DeferOnExecutor {
        capy::continuation cont{};
        auto await_ready() const noexcept -> bool { return false; }
        template<class Ctx>
        auto await_suspend(std::coroutine_handle<> h, Ctx const* ctx) noexcept -> std::coroutine_handle<> {
            cont.h = h;
            ctx->executor.post(cont);
            return std::noop_coroutine();
        }
        auto await_resume() const noexcept -> void {}
    };

    struct TunWakeState : std::enable_shared_from_this<TunWakeState> {
        std::mutex mu;
        std::condition_variable pause_cv;
        corosio::io_context* ctx = nullptr;
        capy::async_event ev;
        std::atomic_bool pending{false}, queued{false}, open{true}, paused{false};
        auto set_paused(bool value) noexcept -> void {
            if (paused.exchange(value, std::memory_order_acq_rel) == value) return;
            std::lock_guard lk(mu);
            pause_cv.notify_all();
        }
        auto notify() noexcept -> void {
            pending.store(true, std::memory_order_release);
            corosio::io_context* target = nullptr;
            {
                std::lock_guard lk(mu);
                if (!open || !ctx || queued.exchange(true, std::memory_order_acq_rel)) return;
                target = ctx;
            }
            std::weak_ptr<TunWakeState> weak = weak_from_this();
            try {
                capy::run_async(target->get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                    [](std::weak_ptr<TunWakeState> w) -> capy::task<> {
                        if (auto s = w.lock()) { s->queued.store(false, std::memory_order_release); s->ev.set(); }
                        co_return;
                    }(std::move(weak)));
            } catch (...) { queued.store(false, std::memory_order_release); }
        }
        auto close() noexcept -> void { std::lock_guard lk(mu); open = false; ctx = nullptr; ev.set(); pause_cv.notify_all(); }
    };

    struct TunWatcher {
        std::shared_ptr<TunWakeState> wake = std::make_shared<TunWakeState>();
        std::jthread thread;
        packet::EndpointTunPort* port = nullptr;
        auto start(corosio::io_context& c, packet::EndpointTunPort& tun) -> void {
            stop();
            { std::lock_guard lk(wake->mu); wake->ctx = &c; wake->open = true; wake->paused = false; }
            port = &tun;
            thread = std::jthread([w = wake, p = &tun](std::stop_token st) noexcept {
                while (!st.stop_requested()) {
                    {
                        std::unique_lock lk(w->mu);
                        w->pause_cv.wait(lk, [&] {
                            return st.stop_requested() || !w->open.load(std::memory_order_acquire) ||
                                   !w->paused.load(std::memory_order_acquire);
                        });
                    }
                    if (st.stop_requested() || !w->open.load(std::memory_order_acquire)) break;
                    auto r = p->wait_readable(std::chrono::milliseconds(250));
                    if (r == packet::EndpointTunWaitResult::readable && !w->paused.load(std::memory_order_acquire)) w->notify();
                    else if (r == packet::EndpointTunWaitResult::error) break;
                }
            });
        }
        auto stop() noexcept -> void {
            if (thread.joinable()) {
                thread.request_stop();
                { std::lock_guard lk(wake->mu); wake->paused.store(false, std::memory_order_release); wake->pause_cv.notify_all(); }
                if (port) port->wake();
                thread.join();
            }
            thread = {}; port = nullptr;
        }
        ~TunWatcher() { stop(); if (wake) wake->close(); }
    };

    inline auto parse_static_addresses(std::span<std::string const> raw_list,
                                       std::span<packet::TunCidr const> outer_hosts)
        -> std::expected<std::vector<packet::TunCidr>, std::string> {
        std::vector<packet::TunCidr> out;
        for (auto const& raw : raw_list) {
            std::optional<packet::TunCidr> cidr;
            if (raw.contains('/')) cidr = packet::parse_tun_cidr(raw, false);
            else if (auto ip = platform::parse_ip_address(raw)) {
                std::uint8_t fam = ip->size == 4 ? 4 : 6;
                cidr = packet::TunCidr{fam, ip->bytes, static_cast<std::uint8_t>(fam == 4 ? 32 : 128)};
                if (fam == 4) std::fill(cidr->address.begin() + 4, cidr->address.end(), 0);
            }
            if (!cidr || !valid_endpoint_ip(cidr->family, cidr->address) ||
                std::ranges::any_of(outer_hosts, [&](auto const& h) { return cidr->family == h.family && cidr->address == h.address; }))
                return std::unexpected("CONNECT-IP TUN local-address is invalid or collides with outer server");
            if (out.size() >= 16) return std::unexpected("too many CONNECT-IP TUN local-addresses");
            out.push_back(*cidr);
        }
        return out;
    }

    inline auto merge_static_addresses(std::span<masque::AddressEntry const> assigned,
                                       std::span<packet::TunCidr const> static_addrs)
        -> std::vector<masque::AddressEntry> {
        std::vector<masque::AddressEntry> merged;
        for (auto const& a : assigned) if (!masque::address_rejection(a)) merged.push_back(a);
        for (auto const& s : static_addrs) {
            if (std::ranges::none_of(merged, [&](auto const& a) { return a.version == s.family; }))
                merged.push_back({0, s.family, s.prefix, s.address});
        }
        return merged;
    }

    inline auto await_bridge_events(capy::async_event& rx_ev, TunWatcher* watcher,
                                    std::chrono::steady_clock::time_point dl) -> capy::task<> {
        using WaitTask = capy::task<capy::results<>>;
        auto wait_ev = [](capy::async_event& e) -> WaitTask { auto [ec] = co_await e.wait(); co_return capy::results<>{ec}; };
        auto wait_dl = [](std::chrono::steady_clock::time_point t) -> WaitTask { auto [ec] = co_await corosio::delay(t); co_return capy::results<>{ec}; };
        std::vector<WaitTask> waits;
        waits.reserve(3);
        waits.push_back(wait_ev(rx_ev));
        if (watcher) waits.push_back(wait_ev(watcher->wake->ev));
        waits.push_back(wait_dl(dl));
        (void)co_await capy::when_any(std::move(waits));
    }
}
