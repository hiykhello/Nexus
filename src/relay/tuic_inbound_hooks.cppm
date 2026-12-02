// TUIC inbound session hooks and per-association UDP state.
module;
#if !defined(_WIN32)
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#else
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <cstring>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
export module relay.tuic_host:hooks;
import std;
import containers.flat_id_map;
import relay;
import relay.session_quota;
import relay.principal_limits;
import net.principal_bytes;
import tuic.wire;
import tuic.application;
import tuic.transport_options;
import tuic.server;
import quic.cid_registry;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;
import socks5;
import rules;
import net.udp_route;
import net.udp_authorization;
import capy;
import corosio;

export namespace relay::tuic_detail {
    using Clock = std::chrono::steady_clock;
    inline constexpr std::size_t kTuicMaxSessions = 256, kTuicMaxStreams = 64, kTuicDefaultWindow = 262144, kTuicUdpBatch = 16;

    struct WakeState { capy::async_event ev; std::mutex mu; std::atomic_bool pending{false}; bool open = true; };

    inline auto udp_peer(corosio::endpoint const& ep) noexcept -> net::UdpEndpoint {
        auto a = ep.address();
        net::UdpEndpoint p{a.is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, ep.port()};
        if (a.is_v4()) { auto b = a.to_v4().to_bytes(); std::ranges::copy(b, p.address.begin()); } else p.address = a.to_v6().to_bytes();
        return p;
    }

    inline auto udp_to_corosio(net::UdpEndpoint const& ep) noexcept -> corosio::endpoint {
        if (ep.family == 6) return {corosio::ipv6_address(ep.address), ep.port};
        corosio::ipv4_address::bytes_type b{};
        std::copy_n(ep.address.begin(), 4, b.begin());
        return {corosio::ipv4_address(b), ep.port};
    }

#if !defined(_WIN32)
    inline auto udp_to_sockaddr(net::UdpEndpoint const& ep, sockaddr_storage& out) noexcept -> socklen_t {
        if (ep.family == 6) {
            sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_port = platform::host_to_net16(ep.port);
            std::memcpy(&a.sin6_addr, ep.address.data(), 16); std::memcpy(&out, &a, sizeof(a)); return static_cast<socklen_t>(sizeof(a));
        }
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = platform::host_to_net16(ep.port);
        std::memcpy(&a.sin_addr, ep.address.data(), 4); std::memcpy(&out, &a, sizeof(a)); return static_cast<socklen_t>(sizeof(a));
    }

    inline auto sockaddr_to_udp(sockaddr_storage const& s, socklen_t len) noexcept -> std::optional<net::UdpEndpoint> {
        if (s.ss_family == AF_INET && len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
            sockaddr_in a{}; std::memcpy(&a, &s, sizeof(a)); net::UdpEndpoint ep{4, {}, platform::net_to_host16(a.sin_port)};
            std::memcpy(ep.address.data(), &a.sin_addr, 4); return ep;
        }
        if (s.ss_family == AF_INET6 && len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
            sockaddr_in6 a{}; std::memcpy(&a, &s, sizeof(a)); if (a.sin6_scope_id != 0) return std::nullopt;
            net::UdpEndpoint ep{6, {}, platform::net_to_host16(a.sin6_port)}; std::memcpy(ep.address.data(), &a.sin6_addr, 16); return ep;
        }
        return std::nullopt;
    }
#endif

    inline auto to_socks5_request(tuic::TargetAddress const& t) -> socks5::Request {
        socks5::Request req{}; req.status = socks5::Status::accepted; req.port = t.port;
        if (t.type == tuic::AddressType::ipv4) { req.address_type = 1; req.address_length = 4; std::copy_n(t.address.begin(), 4, req.address.begin()); }
        else if (t.type == tuic::AddressType::ipv6) { req.address_type = 4; req.address_length = 16; std::copy_n(t.address.begin(), 16, req.address.begin()); }
        else if (t.type == tuic::AddressType::domain && t.domain.size() <= req.address.size()) {
            req.address_type = 3; req.address_length = static_cast<std::uint8_t>(t.domain.size()); std::ranges::copy(t.domain, req.address.begin());
        } else req.status = socks5::Status::invalid_address;
        return req;
    }

    struct TuicHooks {
        using Listener = tuic::Listener<TuicHooks, kTuicMaxSessions, kTuicMaxStreams, kTuicDefaultWindow>;
        Server& routing;
        Listener* listener = nullptr;
        capy::async_event* wake_ev = nullptr;
        std::vector<tuic::UserCredential> const& users;

        struct PendingStream { quic::SessionHandle session; tuic::StreamHandle stream; tuic::TargetAddress target; };
        std::deque<PendingStream> pending_streams;

        struct UdpEntry {
            quic::SessionHandle session; std::uint16_t assoc_id = 0;
            SessionQuota::Lease quota; std::optional<SessionQuota::Lease> principal_lease;
            PrincipalBudget const* principal = nullptr;
            std::array<std::optional<corosio::udp_socket>, 2> sockets; std::array<bool, 2> reader_started{};
            net::UdpAuthorization sources; TrafficRegistration traffic;
            std::shared_ptr<RouteSnapshot const> route; Clock::time_point touched = Clock::now();
            bool over_stream = false, closed = false;
#if defined(_WIN32)
            static constexpr std::size_t kMaxPendingUplinks = 64;
            struct PendingUplink { std::size_t fam = 0; net::UdpEndpoint dst{}; std::vector<std::uint8_t> payload; bool over_stream = false; };
            std::deque<PendingUplink> tx_queue;
            capy::async_event tx_wake, auth_wake;
            bool writer_started = false, sent_any = false;
#endif
            UdpEntry(quic::SessionHandle s, std::uint16_t assoc, SessionQuota::Lease lease,
                TrafficRegistration reg, std::shared_ptr<RouteSnapshot const> snap,
                std::optional<SessionQuota::Lease> pquota, PrincipalBudget const* budget)
                : session(s), assoc_id(assoc), quota(std::move(lease)), principal_lease(std::move(pquota)),
                  principal(budget), traffic(std::move(reg)), route(std::move(snap)) {}
            auto key() const noexcept -> std::uint64_t { return (std::uint64_t{session.slot} << 16) | assoc_id; }
            auto reserve(bool up, std::size_t size, Clock::time_point now) const -> std::optional<PrincipalBytes::Reservation> {
                return principal ? principal->bytes().reserve_datagram(up, size, now) : std::optional<PrincipalBytes::Reservation>(std::in_place);
            }
            auto ensure_socket(corosio::io_context& ctx, std::size_t fam) noexcept -> corosio::udp_socket* {
                if (closed) return nullptr;
                auto& slot = sockets[fam];
                if (slot) return &*slot;
                try {
                    slot.emplace(ctx);
                    if (slot->open(fam == 0 ? corosio::family::v4 : corosio::family::v6)) { slot.reset(); return nullptr; }
                    platform::tune_udp_buffers_native(static_cast<std::uintptr_t>(slot->native_handle()), 0);
                    if (fam == 1 && slot->set_option(corosio::socket_option::v6_only(true))) { slot.reset(); return nullptr; }
                    auto local = fam == 0 ? corosio::endpoint(corosio::ipv4_address::any(), 0)
                                          : corosio::endpoint(corosio::ipv6_address::any(), 0);
                    if (slot->bind(local)) { slot.reset(); return nullptr; }
                    return &*slot;
                } catch (...) { slot.reset(); return nullptr; }
            }
            auto close() noexcept -> void {
                if (!std::exchange(closed, true)) {
#if defined(_WIN32)
                    tx_queue.clear(); tx_wake.set(); auth_wake.set();
#endif
                    for (auto& s : sockets) if (s) s->close();
                }
            }
            ~UdpEntry() { close(); }
        };

        struct PendingUdpReader { std::shared_ptr<UdpEntry> entry; std::size_t fam = 0; };
        std::deque<PendingUdpReader> pending_udp_readers;
#if defined(_WIN32)
        std::deque<std::shared_ptr<UdpEntry>> pending_udp_writers;
#endif
        containers::FlatIdMap<std::uint64_t, std::shared_ptr<UdpEntry>> udp_sockets;
        std::array<std::size_t, kTuicMaxSessions> active_tasks{};
        std::array<std::optional<SessionQuota::Lease>, kTuicMaxSessions> principals{};
        static auto make_empty_stops() noexcept -> std::array<std::stop_source, kTuicMaxSessions> {
            return []<std::size_t... I>(std::index_sequence<I...>) noexcept {
                return std::array<std::stop_source, kTuicMaxSessions>{((void)I, std::stop_source{std::nostopstate})...};
            }(std::make_index_sequence<kTuicMaxSessions>{});
        }
        std::array<std::stop_source, kTuicMaxSessions> session_stops = make_empty_stops();
        std::size_t total_active_tasks = 0;
        bool stopping = false;

        auto finish_task(quic::SessionHandle h) noexcept -> void {
            if (active_tasks[h.slot] > 0) --active_tasks[h.slot];
            if (total_active_tasks > 0) --total_active_tasks;
        }
        auto admit_authenticated(quic::SessionHandle h, std::size_t user) noexcept -> bool {
            auto const* policy = routing.principal_policy(); if (!policy || user >= users.size()) return true;
            auto const* budget = policy->find(users[user].name); if (!budget) return true;
            principals[h.slot] = budget->acquire(PrincipalResource::connection); return principals[h.slot].has_value();
        }
        auto authenticated(quic::SessionHandle, std::size_t) noexcept -> void {}
        auto connect_stream(quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress const& t) noexcept -> void {
            if (stopping) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); return; }
            try {
                if (!session_stops[h.slot].stop_possible()) session_stops[h.slot] = std::stop_source{};
                pending_streams.push_back({h, s, t}); ++active_tasks[h.slot]; ++total_active_tasks; if (wake_ev) wake_ev->set();
            } catch (...) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); }
        }
        auto udp_packet(quic::SessionHandle h, tuic::IncomingUdpPacket pkt) noexcept -> void {
            if (stopping || !listener) return;
            if (pkt.destination.type != tuic::AddressType::ipv4 && pkt.destination.type != tuic::AddressType::ipv6) return;
            auto peer = listener->initial_peer(h); auto* app = listener->app(h);
            if (!peer || !app || app->stopping()) return;
            try {
                auto user = app->auth_user(); std::optional<std::string_view> name;
                if (user && *user < users.size() && !users[*user].name.empty()) name = users[*user].name;
                auto source = udp_peer(*peer);
                net::UdpEndpoint dst{pkt.destination.type == tuic::AddressType::ipv4 ? std::uint8_t{4} : std::uint8_t{6},
                                     pkt.destination.address, pkt.destination.port};
                std::uint64_t const key = (std::uint64_t{h.slot} << 16) | pkt.assoc_id;
                auto it = udp_sockets.find(key);
                std::shared_ptr<RouteSnapshot const> owned_snapshot;
                RouteSnapshot const* snap_ptr = nullptr;
                if (it == udp_sockets.end()) {
                    owned_snapshot = routing.current_route_snapshot();
                    snap_ptr = owned_snapshot.get();
                } else {
                    snap_ptr = it->second->route.get();
                }
                auto const& policy = snap_ptr ? snap_ptr->matcher : routing.routing_policy();
                bool const v4 = dst.family == 4;
                auto selected = net::udp_select(policy,
                    {v4 ? net::UdpTargetKind::ipv4 : net::UdpTargetKind::ipv6, std::span(dst.address).first(v4 ? 4 : 16), dst.port},
                    dst, &source, name);
                if (!selected || selected->outbound != 0) return;
                dst = selected->target;
                auto const now = Clock::now();
                std::shared_ptr<UdpEntry> created_entry;
                UdpEntry* entry_raw = nullptr;
                bool created = false;
                if (it == udp_sockets.end()) {
                    auto lease = routing.acquire_session(); if (!lease) return;
                    auto const* limits = routing.principal_policy();
                    auto const* budget = limits && name ? limits->find(*name) : nullptr;
                    auto principal = budget ? budget->acquire(PrincipalResource::stream) : std::nullopt;
                    if (budget && !principal) return;
                    auto traffic = routing.track_traffic(TrafficProtocol::tuic_udp, ConnectPath::datagrams, source, dst.port, true);
                    created_entry = std::make_shared<UdpEntry>(h, pkt.assoc_id, std::move(*lease),
                        std::move(traffic), std::move(owned_snapshot), std::move(principal), budget);
                    entry_raw = created_entry.get();
                    created = true;
                } else {
                    entry_raw = it->second.get();
                }
                auto& entry = *entry_raw;
                std::size_t const fam = dst.family == 4 ? 0u : 1u;
                auto* sock = entry.ensure_socket(routing.executor_context(), fam); if (!sock) return;
#if !defined(_WIN32)
                auto credit = entry.reserve(true, pkt.payload.size(), now); if (!credit) return;
                auto authorization = entry.sources.begin(dst); if (!authorization) return;
                sockaddr_storage ss; auto const slen = udp_to_sockaddr(dst, ss);
                static constexpr std::uint8_t kEmpty = 0;
#if defined(MSG_NOSIGNAL)
                constexpr int kSendFlags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
                constexpr int kSendFlags = MSG_DONTWAIT;
#endif
                int const fd = static_cast<int>(sock->native_handle());
                ssize_t sent = -1;
                do {
                    sent = ::sendto(fd, pkt.payload.empty() ? &kEmpty : pkt.payload.data(), pkt.payload.size(),
                        kSendFlags, reinterpret_cast<sockaddr const*>(&ss), slen);
                } while (sent < 0 && errno == EINTR);
                bool const ok = sent == static_cast<ssize_t>(pkt.payload.size());
                (void)entry.sources.finish(*authorization, ok);
                if (created) { if (!ok) { entry.close(); return; } udp_sockets.emplace(key, created_entry); }
                if (ok) {
                    credit->complete(pkt.payload.size()); entry.touched = now;
                    entry.over_stream = pkt.over_stream; entry.traffic.count(true, pkt.payload.size());
                    if (!entry.reader_started[fam]) {
                        try {
                            pending_udp_readers.push_back({created ? created_entry : it->second, fam});
                            entry.reader_started[fam] = true; ++active_tasks[h.slot]; ++total_active_tasks;
                            if (wake_ev) wake_ev->set();
                        } catch (...) {
                            if (created) { udp_sockets.erase(key); entry.close(); }
                            throw;
                        }
                    }
                }
#else
                if (entry.tx_queue.size() >= UdpEntry::kMaxPendingUplinks) { if (created) entry.close(); return; }
                auto entry_ptr = created ? created_entry : it->second;
                bool inserted = false;
                try {
                    entry.tx_queue.push_back({fam, dst, std::move(pkt.payload), pkt.over_stream});
                    if (created) { udp_sockets.emplace(key, entry_ptr); inserted = true; }
                    entry.tx_wake.set();
                    if (!entry.writer_started) {
                        pending_udp_writers.push_back(entry_ptr);
                        entry.writer_started = true; ++active_tasks[h.slot]; ++total_active_tasks;
                        if (wake_ev) wake_ev->set();
                    }
                    if (!entry.reader_started[fam]) {
                        pending_udp_readers.push_back({entry_ptr, fam});
                        entry.reader_started[fam] = true; ++active_tasks[h.slot]; ++total_active_tasks;
                        if (wake_ev) wake_ev->set();
                    }
                } catch (...) {
                    if (inserted) udp_sockets.erase(key);
                    if (created) entry.close();
                    throw;
                }
#endif
            } catch (...) {}
        }
        auto udp_dissociate(quic::SessionHandle h, std::uint16_t assoc_id) noexcept -> void {
            if (auto it = udp_sockets.find((std::uint64_t{h.slot} << 16) | assoc_id); it != udp_sockets.end()) { it->second->close(); udp_sockets.erase(it); }
        }
        auto transport_closed(quic::SessionHandle h) noexcept -> void {
            session_stops[h.slot].request_stop();
            for (auto it = udp_sockets.begin(); it != udp_sockets.end(); )
                if (it->second->session == h) { it->second->close(); it = udp_sockets.erase(it); } else ++it;
            if (wake_ev) wake_ev->set();
        }
        auto session_drained(quic::SessionHandle h) const noexcept -> bool { return active_tasks[h.slot] == 0; }
        auto session_destroyed(quic::SessionHandle h) noexcept -> void { principals[h.slot].reset(); session_stops[h.slot] = std::stop_source{std::nostopstate}; }
        auto close_all_udp() noexcept -> void { for (auto& [k, e] : udp_sockets) e->close(); udp_sockets.clear(); }
        auto clear_pending() noexcept -> void {
            while (!pending_streams.empty()) {
                auto st = std::move(pending_streams.front()); pending_streams.pop_front();
                if (auto* app = listener ? listener->app(st.session) : nullptr) app->release_stream(st.stream);
                finish_task(st.session);
            }
            while (!pending_udp_readers.empty()) { auto r = std::move(pending_udp_readers.front()); pending_udp_readers.pop_front(); r.entry->close(); finish_task(r.entry->session); }
#if defined(_WIN32)
            while (!pending_udp_writers.empty()) { auto e = std::move(pending_udp_writers.front()); pending_udp_writers.pop_front(); e->close(); finish_task(e->session); }
#endif
        }
        auto expire_udp(Clock::time_point now) noexcept -> void {
            for (auto it = udp_sockets.begin(); it != udp_sockets.end(); )
                if (it->second->traffic.close_requested() || now - it->second->touched >= std::chrono::minutes(5)) { it->second->close(); it = udp_sockets.erase(it); } else ++it;
        }
        auto pending_empty() const noexcept -> bool {
            return pending_streams.empty() && pending_udp_readers.empty()
#if defined(_WIN32)
                && pending_udp_writers.empty()
#endif
                ;
        }
    };
}
