module;
#if !defined(_WIN32)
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
module relay.tuic_host;
import std;
import containers.flat_id_map;
import relay;
import relay.session_quota;
import relay.principal_limits;
import net.principal_bytes;
import relay.stream_relay;
import tuic.wire;
import tuic.application;
import tuic.transport_options;
import tuic.stream;
import tuic.server;
import tls.ech_server;
import tls.server_credential;
import quic.cid_registry;
import quic.datagram_port;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;
import socks5;
import rules;
import net.udp_route;
import net.udp_authorization;
import net.stream_relay;
import capy;
import corosio;

namespace relay {
    namespace {
        using Clock = std::chrono::steady_clock;
        inline constexpr std::size_t kTuicMaxSessions = 256, kTuicMaxStreams = 64, kTuicDefaultWindow = 262144, kTuicUdpBatch = 16;

        struct WakeState { capy::async_event ev; std::mutex mu; std::atomic_bool pending{false}; bool open = true; };

        auto udp_peer(corosio::endpoint const& ep) noexcept -> net::UdpEndpoint {
            auto a = ep.address();
            net::UdpEndpoint p{a.is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, ep.port()};
            if (a.is_v4()) { auto b = a.to_v4().to_bytes(); std::ranges::copy(b, p.address.begin()); } else p.address = a.to_v6().to_bytes();
            return p;
        }
        auto udp_to_sockaddr(net::UdpEndpoint const& ep, sockaddr_storage& out) noexcept -> socklen_t {
            out = {};
            if (ep.family == 6) {
                sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_port = platform::host_to_net16(ep.port);
                std::memcpy(&a.sin6_addr, ep.address.data(), 16); std::memcpy(&out, &a, sizeof(a)); return static_cast<socklen_t>(sizeof(a));
            }
            sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = platform::host_to_net16(ep.port);
            std::memcpy(&a.sin_addr, ep.address.data(), 4); std::memcpy(&out, &a, sizeof(a)); return static_cast<socklen_t>(sizeof(a));
        }
        auto sockaddr_to_udp(sockaddr_storage const& s, socklen_t len) noexcept -> std::optional<net::UdpEndpoint> {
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
        auto to_socks5_request(tuic::TargetAddress const& t) -> socks5::Request {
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
                        platform::disable_udp_connreset(static_cast<int>(slot->native_handle()));
                        if (fam == 1 && slot->set_option(corosio::socket_option::v6_only(true))) { slot.reset(); return nullptr; }
                        auto local = fam == 0 ? corosio::endpoint(corosio::ipv4_address::any(), 0)
                                              : corosio::endpoint(corosio::ipv6_address::any(), 0);
                        if (slot->bind(local)) { slot.reset(); return nullptr; }
                        return &*slot;
                    } catch (...) { slot.reset(); return nullptr; }
                }
                auto close() noexcept -> void { if (!std::exchange(closed, true)) for (auto& s : sockets) if (s) s->close(); }
                ~UdpEntry() { close(); }
            };

            struct PendingUdpReader { std::shared_ptr<UdpEntry> entry; std::size_t fam = 0; };
            std::deque<PendingUdpReader> pending_udp_readers;
            containers::FlatIdMap<std::uint64_t, std::shared_ptr<UdpEntry>> udp_sockets;
            std::array<std::size_t, kTuicMaxSessions> active_tasks{};
            std::array<std::optional<SessionQuota::Lease>, kTuicMaxSessions> principals{};
            std::array<std::stop_source, kTuicMaxSessions> session_stops{};
            std::size_t total_active_tasks = 0;
            bool stopping = false;

            auto finish_task(quic::SessionHandle h) noexcept -> void { if (active_tasks[h.slot] > 0) --active_tasks[h.slot]; if (total_active_tasks > 0) --total_active_tasks; }
            auto admit_authenticated(quic::SessionHandle h, std::size_t user) noexcept -> bool {
                auto const* policy = routing.principal_policy(); if (!policy || user >= users.size()) return true;
                auto const* budget = policy->find(users[user].name); if (!budget) return true;
                principals[h.slot] = budget->acquire(PrincipalResource::connection); return principals[h.slot].has_value();
            }
            auto authenticated(quic::SessionHandle, std::size_t) noexcept -> void {}
            auto connect_stream(quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress const& t) noexcept -> void {
                if (stopping) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); return; }
                try { pending_streams.push_back({h, s, t}); ++active_tasks[h.slot]; ++total_active_tasks; if (wake_ev) wake_ev->set(); }
                catch (...) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); }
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
                    auto snapshot = it == udp_sockets.end() ? routing.current_route_snapshot() : it->second->route;
                    auto const& policy = snapshot ? snapshot->matcher : routing.routing_policy();
                    bool const v4 = dst.family == 4;
                    auto selected = net::udp_select(policy,
                        {v4 ? net::UdpTargetKind::ipv4 : net::UdpTargetKind::ipv6, std::span(dst.address).first(v4 ? 4 : 16), dst.port},
                        dst, &source, name);
                    if (!selected || selected->outbound != 0) return;
                    dst = selected->target;
                    auto const now = Clock::now();
                    std::shared_ptr<UdpEntry> entry_ptr; bool created = false;
                    if (it == udp_sockets.end()) {
                        auto lease = routing.acquire_session(); if (!lease) return;
                        auto const* limits = routing.principal_policy();
                        auto const* budget = limits && name ? limits->find(*name) : nullptr;
                        auto principal = budget ? budget->acquire(PrincipalResource::stream) : std::nullopt;
                        if (budget && !principal) return;
                        auto traffic = routing.track_traffic(TrafficProtocol::tuic_udp, ConnectPath::datagrams, source, dst.port, true);
                        entry_ptr = std::make_shared<UdpEntry>(h, pkt.assoc_id, std::move(*lease),
                            std::move(traffic), std::move(snapshot), std::move(principal), budget);
                        created = true;
                    } else entry_ptr = it->second;
                    auto& entry = *entry_ptr;
                    auto credit = entry.reserve(true, pkt.payload.size(), now); if (!credit) return;
                    std::size_t const fam = dst.family == 4 ? 0u : 1u;
                    auto* sock = entry.ensure_socket(routing.executor_context(), fam); if (!sock) return;
                    auto authorization = entry.sources.begin(dst); if (!authorization) return;
                    sockaddr_storage ss{}; auto const slen = udp_to_sockaddr(dst, ss);
                    static constexpr std::uint8_t kEmpty = 0;
                    platform::UdpSendSlot slot{reinterpret_cast<sockaddr const*>(&ss), slen,
                        pkt.payload.empty() ? &kEmpty : pkt.payload.data(), pkt.payload.size()};
                    auto sent = platform::send_udp_batch(static_cast<int>(sock->native_handle()), std::span(&slot, 1));
                    bool const ok = sent && *sent == 1;
                    (void)entry.sources.finish(*authorization, ok);
                    if (created) { if (!ok) { entry.close(); return; } udp_sockets.emplace(key, entry_ptr); }
                    if (ok) {
                        credit->complete(pkt.payload.size()); entry.touched = now;
                        entry.over_stream = pkt.over_stream; entry.traffic.count(true, pkt.payload.size());
                        if (!entry.reader_started[fam]) {
                            pending_udp_readers.push_back({entry_ptr, fam});
                            entry.reader_started[fam] = true; ++active_tasks[h.slot]; ++total_active_tasks;
                            if (wake_ev) wake_ev->set();
                        }
                    }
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
            auto session_destroyed(quic::SessionHandle h) noexcept -> void { principals[h.slot].reset(); session_stops[h.slot] = {}; }
            auto close_all_udp() noexcept -> void { for (auto& [k, e] : udp_sockets) e->close(); udp_sockets.clear(); }
            auto clear_pending() noexcept -> void {
                while (!pending_streams.empty()) {
                    auto st = std::move(pending_streams.front()); pending_streams.pop_front();
                    if (auto* app = listener ? listener->app(st.session) : nullptr) app->release_stream(st.stream);
                    finish_task(st.session);
                }
                while (!pending_udp_readers.empty()) { auto r = std::move(pending_udp_readers.front()); pending_udp_readers.pop_front(); r.entry->close(); finish_task(r.entry->session); }
            }
            auto expire_udp(Clock::time_point now) noexcept -> void {
                for (auto it = udp_sockets.begin(); it != udp_sockets.end(); )
                    if (it->second->traffic.close_requested() || now - it->second->touched >= std::chrono::minutes(5)) { it->second->close(); it = udp_sockets.erase(it); } else ++it;
            }
            auto pending_empty() const noexcept -> bool { return pending_streams.empty() && pending_udp_readers.empty(); }
        };
    }

    struct TuicHost::Impl {
        struct Worker {
            Server routing{RoutingOnly{}};
            TuicHooks hooks;
            TuicHooks::Listener listener;
            std::shared_ptr<WakeState> wake = std::make_shared<WakeState>();
            std::stop_source stop_tasks;
            std::atomic_bool probe_pending{false};
            std::unique_ptr<std::uint8_t[]> udp_rx_slab;
            bool listener_launched = false, listener_done = false;

            Worker(Server& parent, std::size_t idx, std::size_t count, tls::ServerCredential const* cred,
                   std::shared_ptr<tls::AtomicServerCredential> atomic_cred,
                   std::vector<tuic::UserCredential> const& users, tuic::ClientTransportOptions opts,
                   std::shared_ptr<tls::EchServerKeys const> ech_keys)
                : hooks{routing, nullptr, nullptr, users},
                  listener(routing.executor_context(), cred, std::move(atomic_cred), users, opts, hooks, std::move(ech_keys)) {
                routing.inherit_routing(parent, idx, count); hooks.listener = &listener; hooks.wake_ev = &wake->ev; listener.set_wake(&wake->ev);
            }
            auto post_wake() noexcept -> void {
                std::lock_guard lock(wake->mu);
                if (!wake->open || wake->pending.exchange(true, std::memory_order_acq_rel)) return;
                try {
                    capy::run_async(routing.executor_context().get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                        [](std::shared_ptr<WakeState> st) -> capy::task<> {
                            st->pending.exchange(false, std::memory_order_acq_rel); st->ev.set(); co_return;
                        }(wake));
                } catch (...) { wake->pending.store(false, std::memory_order_release); }
            }
            auto close_wake() noexcept -> void { std::lock_guard lock(wake->mu); wake->open = false; }
            auto begin_stop() noexcept -> void {
                hooks.stopping = true; hooks.close_all_udp(); hooks.clear_pending(); stop_tasks.request_stop(); listener.stop();
            }
            ~Worker() { close_wake(); begin_stop(); listener.set_wake(nullptr); hooks.wake_ev = nullptr; routing.stop(); listener.maintain(); }
        };

        Server& parent;
        tls::ServerCredential const* credential = nullptr;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential{};
        std::shared_ptr<tls::EchServerKeys const> ech_keys{};
        std::vector<tuic::UserCredential> users;
        tuic::ClientTransportOptions options;
        std::vector<std::unique_ptr<Worker>> workers;
        std::vector<std::thread> threads;
        std::atomic_bool stop_flag{false}, failed_flag{false};

        static auto handle_stream(Worker& w, quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress target) -> capy::task<> {
            struct Done { Worker& w; quic::SessionHandle h; ~Done() noexcept { w.hooks.finish_task(h); w.wake->ev.set(); w.listener.notify(); } } done{w, h};
            auto* app = w.listener.app(h); if (!app || app->stopping()) co_return;
            tuic::TcpStream<typename TuicHooks::Listener::App, TuicHooks::Listener> ch(*app, w.listener, s);
            auto lease = w.routing.acquire_session(); if (!lease) co_return;
            Session session(w.routing.executor_context()); w.routing.attach_session(session, std::move(*lease));
            if (auto peer = w.listener.initial_peer(h)) session.datagram_source = udp_peer(*peer);
            std::stop_callback stop_on_host(w.stop_tasks.get_token(), [&]() noexcept { session.close(); });
            std::stop_callback stop_on_sess(w.hooks.session_stops[h.slot].get_token(), [&]() noexcept { session.close(); });
            if (auto user = app->auth_user(); user && *user < w.hooks.users.size() &&
                !session.admit_principal(w.hooks.users[*user].name, PrincipalResource::stream)) { session.close(); co_return; }
            auto req = to_socks5_request(target);
            if (req.status != socks5::Status::accepted) { session.close(); co_return; }
            session.begin_traffic(TrafficProtocol::tuic, req.port);
            auto const& policy = session.route_snapshot ? session.route_snapshot->matcher : w.routing.routing_policy();
            if (auto code = co_await dial_destination(session, w.routing.executor_context(), policy, req, session.handshake_deadline);
                code || session.closed) { session.close(); co_return; }
            std::stop_callback cancel_channel(session.stop.get_token(), [&]() noexcept { ch.cancel(); });
            session.relaying = true; session.touched = Clock::now();
            (void)co_await capy::when_all(stream_relay::direction(session, stream_relay::upload(session, ch)),
                                          stream_relay::direction(session, stream_relay::download(session, ch)));
            session.close();
        }

        static auto forward_downlink(Worker& w, TuicHooks::UdpEntry& entry, net::UdpEndpoint const& peer,
            std::span<std::uint8_t const> payload, Clock::time_point now) noexcept -> bool {
            if (!entry.sources.accepts(peer)) return false;
            auto* app = w.listener.app(entry.session); if (!app || app->stopping()) return false;
            auto credit = entry.reserve(false, payload.size(), now); if (!credit) return false;
            tuic::TargetAddress src{peer.family == 4 ? tuic::AddressType::ipv4 : tuic::AddressType::ipv6, {}, peer.address, peer.port};
            if (entry.over_stream) credit->submit();
            if (app->send_udp(entry.assoc_id, src, payload, entry.over_stream)) {
                credit->complete(payload.size()); entry.touched = now; entry.traffic.count(false, payload.size());
                return true;
            }
            return false;
        }

        static auto udp_reader(Worker& w, std::shared_ptr<TuicHooks::UdpEntry> entry, std::size_t fam) -> capy::task<> {
            struct Done {
                Worker& w; std::shared_ptr<TuicHooks::UdpEntry> entry;
                ~Done() noexcept {
                    if (auto it = w.hooks.udp_sockets.find(entry->key());
                        it != w.hooks.udp_sockets.end() && it->second == entry && !entry->closed) w.hooks.udp_sockets.erase(it);
                    entry->close(); w.hooks.finish_task(entry->session); w.wake->ev.set(); w.listener.notify();
                }
            } done{w, entry};
            auto& sock = *entry->sockets[fam];
#if !defined(_WIN32)
            auto drain = [&]() -> bool {
                if (!w.udp_rx_slab) { w.udp_rx_slab.reset(new (std::nothrow) std::uint8_t[kTuicUdpBatch * 65535]); if (!w.udp_rx_slab) return false; }
                std::array<platform::UdpRecvSlot, kTuicUdpBatch> slots{};
                for (std::size_t i = 0; i < kTuicUdpBatch; ++i) { slots[i].data = w.udp_rx_slab.get() + i * 65535; slots[i].capacity = 65535; }
                bool sent_any = false;
                for (int round = 0; round < 4 && !entry->closed && !w.hooks.stopping; ++round) {
                    int const fd = static_cast<int>(sock.native_handle()); if (fd < 0) return false;
                    auto got = platform::recv_udp_batch(fd, slots);
                    if (!got) {
                        auto const e = got.error();
                        if (e == std::errc::connection_refused || e == std::errc::connection_reset || e == std::errc::network_reset || e == std::errc::message_size) continue;
                        return false;
                    }
                    if (*got == 0) break;
                    auto const now = Clock::now(); auto* app = w.listener.app(entry->session); if (!app || app->stopping()) return false;
                    for (std::size_t i = 0; i < *got && !entry->closed && !w.hooks.stopping; ++i) {
                        if (slots[i].truncated) continue;
                        if (auto peer = sockaddr_to_udp(slots[i].peer, slots[i].peer_len);
                            peer && forward_downlink(w, *entry, *peer, {slots[i].data, slots[i].received}, now)) sent_any = true;
                    }
                    if (*got < kTuicUdpBatch) break;
                }
                if (sent_any) w.listener.notify();
                return true;
            };
            while (!entry->closed && !w.hooks.stopping) {
                if (!drain() || entry->closed || w.hooks.stopping) break;
                auto [ec] = co_await sock.wait(corosio::wait_type::read);
                if (entry->closed || w.hooks.stopping) break;
                if (ec && ec != std::errc::connection_refused && ec != std::errc::connection_reset) break;
            }
#else
            std::unique_ptr<std::uint8_t[]> buf(new (std::nothrow) std::uint8_t[65535]); if (!buf) co_return;
            while (!entry->closed && !w.hooks.stopping) {
                corosio::endpoint src_ep; auto [ec, n] = co_await sock.recv_from(capy::mutable_buffer(buf.get(), 65535), src_ep);
                if (entry->closed || w.hooks.stopping) break;
                if (ec) { if (ec == std::errc::connection_refused || ec == std::errc::connection_reset || ec == std::errc::message_size) continue; break; }
                if (forward_downlink(w, *entry, udp_peer(src_ep), {buf.get(), n}, Clock::now())) w.listener.notify();
            }
#endif
        }

        static auto launch_pending(Worker& w) noexcept -> void {
            auto ex = w.routing.executor_context().get_executor();
            while (!w.hooks.pending_streams.empty()) {
                auto st = std::move(w.hooks.pending_streams.front()); w.hooks.pending_streams.pop_front();
                auto* app = w.listener.app(st.session);
                if (!app || app->stopping() || w.hooks.stopping) { if (app) app->release_stream(st.stream); w.hooks.finish_task(st.session); continue; }
                try { capy::run_async(ex, [] {}, [](std::exception_ptr) noexcept {})(handle_stream(w, st.session, st.stream, std::move(st.target))); }
                catch (...) { if (auto* a = w.listener.app(st.session)) a->release_stream(st.stream); w.hooks.finish_task(st.session); }
            }
            while (!w.hooks.pending_udp_readers.empty()) {
                auto r = std::move(w.hooks.pending_udp_readers.front()); w.hooks.pending_udp_readers.pop_front();
                if (r.entry->closed || w.hooks.stopping || !r.entry->sockets[r.fam]) { w.hooks.finish_task(r.entry->session); continue; }
                try { capy::run_async(ex, [] {}, [](std::exception_ptr) noexcept {})(udp_reader(w, std::move(r.entry), r.fam)); }
                catch (...) { r.entry->close(); w.hooks.finish_task(r.entry->session); }
            }
        }

        auto maintain_worker(Worker& w) -> capy::task<> {
            auto next_housekeeping = Clock::now();
            while (!stop_flag.load(std::memory_order_acquire) && (!w.listener_launched || !w.listener_done)) {
                w.wake->ev.clear();
                if (stop_flag.load(std::memory_order_acquire) || (w.listener_launched && w.listener_done)) break;
                if (w.probe_pending.exchange(false, std::memory_order_acq_rel)) w.routing.start_pending_probe();
                launch_pending(w);
                auto const now = Clock::now();
                if (now >= next_housekeeping) {
                    w.routing.start_pending_probe(); w.routing.maintain_dns_transports();
                    w.routing.process_traffic_closes(); w.hooks.expire_udp(now);
                    bool const active = w.listener.sessions() > 0 || w.hooks.total_active_tasks > 0 || !w.hooks.udp_sockets.empty();
                    next_housekeeping = now + (active ? std::chrono::milliseconds(50) : std::chrono::milliseconds(2000));
                }
                w.listener.maintain();
                if (w.wake->ev.is_set() || !w.hooks.pending_empty() || w.probe_pending.load(std::memory_order_acquire)) continue;
                (void)co_await corosio::timeout(w.wake->ev.wait(), next_housekeeping);
            }
            w.begin_stop();
            while (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) {
                w.wake->ev.clear(); w.listener.maintain();
                if (w.listener.driver_drained() && (!w.listener_launched || w.listener_done) && w.hooks.total_active_tasks == 0) break;
                (void)co_await corosio::timeout(w.wake->ev.wait(), Clock::now() + std::chrono::milliseconds(10));
            }
            w.listener.maintain();
        }

        auto pump_worker(Worker& w) noexcept -> void {
            auto& ctx = w.routing.executor_context(); bool maint_done = false;
            try {
                ctx.restart();
                if (!stop_flag.load(std::memory_order_acquire)) {
                    capy::run_async(ctx.get_executor(),
                        [&w](auto) noexcept { w.listener_done = true; w.wake->ev.set(); },
                        [this, &w](std::exception_ptr) noexcept { failed_flag.store(true, std::memory_order_release); w.listener_done = true; w.wake->ev.set(); })(w.listener.run());
                    w.listener_launched = true;
                }
                capy::run_async(ctx.get_executor(),
                    [&maint_done, &ctx]() noexcept { maint_done = true; ctx.stop(); },
                    [this, &maint_done, &ctx, &w](std::exception_ptr) noexcept { failed_flag.store(true, std::memory_order_release); w.begin_stop(); maint_done = true; ctx.stop(); })(maintain_worker(w));
                if (!maint_done) (void)ctx.run();
            } catch (...) { failed_flag.store(true, std::memory_order_release); }
            w.close_wake(); w.begin_stop();
            if (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) {
                try { ctx.restart(); while (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) { (void)ctx.run_for(std::chrono::milliseconds(10)); w.listener.maintain(); } }
                catch (...) { failed_flag.store(true, std::memory_order_release); }
            }
            w.listener.set_wake(nullptr); w.hooks.wake_ev = nullptr; w.routing.stop();
            try { w.listener.maintain(); } catch (...) { failed_flag.store(true, std::memory_order_release); }
        }
    };

    TuicHost::TuicHost(Server& routing_source, tls::ServerCredential const& credential, std::vector<tuic::UserCredential> users,
                       tuic::ClientTransportOptions options, std::shared_ptr<tls::EchServerKeys const> ech_keys)
        : impl_(std::make_unique<Impl>(routing_source, &credential, nullptr, std::move(ech_keys), std::move(users), options)) {}
    TuicHost::TuicHost(Server& routing_source, std::shared_ptr<tls::AtomicServerCredential> atomic_credential, std::vector<tuic::UserCredential> users,
                       tuic::ClientTransportOptions options, std::shared_ptr<tls::EchServerKeys const> ech_keys)
        : impl_(std::make_unique<Impl>(routing_source, nullptr, std::move(atomic_credential), std::move(ech_keys), std::move(users), options)) {}
    TuicHost::~TuicHost() { stop(); }

    auto TuicHost::start(corosio::endpoint listen_ep, unsigned count) -> std::expected<std::uint16_t, std::string> {
        if (!impl_->workers.empty() || !count) return std::unexpected("invalid TUIC worker start");
        auto prepared = impl_->parent.prepare_routing(count, true);
        if (!prepared) return std::unexpected(prepared.error().message());
        impl_->stop_flag.store(false, std::memory_order_release); impl_->failed_flag.store(false, std::memory_order_release);
        std::uint16_t bound = listen_ep.port();
        try {
            for (unsigned i = 0; i < count; ++i) {
                auto w = std::make_unique<Impl::Worker>(impl_->parent, i, count, impl_->credential, impl_->atomic_credential, impl_->users, impl_->options, impl_->ech_keys);
                auto activated = w->routing.activate_context();
                if (!activated) { w.reset(); stop(); return std::unexpected(activated.error().message()); }
                auto res = w->listener.prepare(corosio::endpoint(listen_ep, bound), count > 1);
                if (!res) { w.reset(); stop(); return std::unexpected(res.error().message()); }
                bound = res->port(); impl_->workers.push_back(std::move(w));
            }
            for (auto& w : impl_->workers) w->listener.start();
            for (auto& w : impl_->workers) impl_->threads.emplace_back([this, ptr = w.get()] { impl_->pump_worker(*ptr); });
        } catch (std::exception const& e) { stop(); return std::unexpected(e.what()); }
        catch (...) { stop(); return std::unexpected("TUIC worker startup failed"); }
        return bound;
    }

    auto TuicHost::healthy() const noexcept -> bool { return !impl_->failed_flag.load(std::memory_order_acquire); }
    auto TuicHost::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
        if (impl_->workers.empty()) return false;
        auto& w = *impl_->workers.front();
        if (!w.routing.queue_outbound_probe(std::move(probe))) return false;
        w.probe_pending.store(true, std::memory_order_release); w.post_wake(); return true;
    }
    auto TuicHost::stop() noexcept -> void {
        if (!impl_) return;
        impl_->stop_flag.store(true, std::memory_order_release);
        for (auto& w : impl_->workers) w->post_wake();
        for (auto& t : impl_->threads) if (t.joinable()) t.join();
        for (std::size_t i = impl_->threads.size(); i < impl_->workers.size(); ++i) impl_->pump_worker(*impl_->workers[i]);
        impl_->threads.clear(); impl_->workers.clear(); impl_->parent.stop();
    }
}
