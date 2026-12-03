// OpenVPN Server Endpoint Host implementation (event-driven Corosio UDP & TCP listeners).
module;
#include <boost/capy/buffers.hpp>
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/when_all.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/ipv6_address.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
#include <boost/corosio/udp_socket.hpp>

module relay.endpoints.openvpn_server;
import std;
import containers.flat_hash_map;
import config.endpoint_types;
import config.listen_types;
import platform.ip_address;
import platform.linux_random;
import platform.socket_fast_io;
import openvpn.types;
import openvpn.wire;
import openvpn.session;
import relay.listener_options;
import relay.endpoints.openvpn_server_pool;
import relay.endpoints.openvpn_server_session;
import capy;
import corosio;

namespace relay::endpoints {
    namespace {
        namespace io = ::corosio;
        using Clock = std::chrono::steady_clock;
        using namespace ovpn_srv_detail;
        constexpr auto kDataV2Op = static_cast<std::uint8_t>(openvpn::Opcode::data_v2);

        auto now_ms() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count()); }
        auto make_ep_key(io::endpoint const& ep) noexcept -> ServerEndpointKey {
            ServerEndpointKey k{.v6 = ep.address().is_v6(), .port = ep.port()};
            if (k.v6) std::ranges::copy(ep.address().to_v6().to_bytes(), k.addr.begin()); else std::ranges::copy(ep.address().to_v4().to_bytes(), k.addr.begin());
            return k;
        }
        auto to_socket_peer(io::endpoint const& ep) noexcept -> platform::SocketPeer {
            platform::SocketPeer p{.family = static_cast<std::uint8_t>(ep.address().is_v4() ? 4 : 6), .port = ep.port()};
            if (p.family == 4) std::ranges::copy(ep.address().to_v4().to_bytes(), p.address.begin()); else std::ranges::copy(ep.address().to_v6().to_bytes(), p.address.begin());
            return p;
        }
        auto make_listen_endpoint(config::OpenVpnServerEndpoint const& cfg) -> std::expected<io::endpoint, std::string> {
            auto mk = [&](bool v6, std::span<std::uint8_t const> a) {
                if (v6) { io::ipv6_address::bytes_type b{}; std::copy_n(a.begin(), 16, b.begin()); return io::endpoint(io::ipv6_address(b), cfg.listen_port); }
                io::ipv4_address::bytes_type b{}; std::copy_n(a.begin(), 4, b.begin()); return io::endpoint(io::ipv4_address(b), cfg.listen_port);
            };
            if (std::ranges::all_of(cfg.listen_address, [](std::uint8_t b) { return b == 0; }) && !cfg.listen_host.empty()) {
                auto p = platform::parse_ip_address(cfg.listen_host);
                return p ? std::expected<io::endpoint, std::string>(mk(p->size != 4, p->view())) : std::unexpected("invalid OpenVPN server listen_host");
            }
            return mk(cfg.listen_ipv6, cfg.listen_address);
        }
        struct ArmedTimer {
            capy::async_event wake; std::optional<std::uint64_t> armed_ms; bool pending = false;
            auto begin_tick() noexcept -> void { wake.clear(); pending = false; armed_ms.reset(); }
            auto wake_unconditional() noexcept -> void { wake.set(); }
            auto maybe_wake(bool force, std::optional<std::uint64_t> dl) noexcept -> void {
                if (!pending && (force || (dl && (!armed_ms || *dl < *armed_ms)))) { pending = true; wake.set(); }
            }
        };
        struct UdpPeer {
            io::endpoint remote; ServerEndpointKey ep_key; ServerClientSession session; bool connected_notified = false, registered = false;
            UdpPeer(io::endpoint r, ServerSharedConfig const& sh, IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms)
                : remote(r), ep_key(make_ep_key(r)), session(sh, pool, sid, ms) {}
        };
        struct TcpPeer : std::enable_shared_from_this<TcpPeer> {
            io::tcp_socket socket; ServerClientSession session;
            std::deque<std::vector<std::uint8_t>> tx_queue; capy::async_event tx_event; ArmedTimer timer;
            std::vector<std::uint8_t> rx_buf; std::size_t rx_head = 0; std::optional<Clock::time_point> drain_deadline;
            bool closed = false, draining_tx = false, connected_notified = false, registered = false;
            TcpPeer(io::tcp_socket s, ServerSharedConfig const& sh, IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms)
                : socket(std::move(s)), session(sh, pool, sid, ms) {}
            auto enqueue_framed(std::vector<std::uint8_t> f) -> bool { if (closed || draining_tx || tx_queue.size() >= 512) return false; tx_queue.push_back(std::move(f)); tx_event.set(); return true; }
            auto enqueue_wire(std::span<std::uint8_t const> w) -> bool { if (closed || draining_tx || tx_queue.size() >= 512) return false; auto f = openvpn::encode_tcp_frame(w); return f && enqueue_framed(std::move(*f)); }
            auto begin_tx_drain() noexcept -> void { if (closed || draining_tx) return; draining_tx = true; drain_deadline = Clock::now() + std::chrono::milliseconds(500); tx_event.set(); timer.wake_unconditional(); }
            auto stop() noexcept -> void { if (closed) return; closed = true; draining_tx = false; drain_deadline.reset(); tx_event.set(); timer.wake_unconditional(); socket.cancel(); }
        };
    }

    struct OpenVpnServerHost::Impl : std::enable_shared_from_this<Impl> {
        static constexpr std::size_t kMaxPendingHandshakes = 64;
        io::io_context& context; ServerSharedConfig shared; OpenVpnServerCallbacks callbacks; IpLeasePool pool;
        std::optional<io::udp_socket> udp; std::optional<io::tcp_acceptor> acceptor;
        std::deque<std::pair<io::endpoint, std::vector<std::uint8_t>>> udp_tx_queue;
        bool udp_tx_in_flight = false;
        capy::async_event udp_tx_event, stop_event; ArmedTimer udp_timer; std::stop_source stop_src;
        containers::FlatHashMap<ServerEndpointKey, std::shared_ptr<UdpPeer>, ServerEndpointKeyHash> udp_pending_by_ep, udp_by_ep;
        containers::FlatHashMap<std::uint32_t, std::shared_ptr<UdpPeer>> udp_by_pid;
        std::vector<std::shared_ptr<TcpPeer>> tcp_pending;
        containers::FlatHashMap<std::uint32_t, std::shared_ptr<TcpPeer>> tcp_by_pid;
        mutable std::mutex stats_mutex; OpenVpnServerStats stats_data{};
        std::atomic<std::uint64_t> data_rx_packets{0}, data_tx_packets{0};
        std::atomic<std::uint16_t> bound_port_val{0}; std::atomic<bool> running_flag{false}, stopped_flag{false}, admitting_flag{true};
        std::atomic<std::size_t> active_tasks{0};
        std::mutex cross_tx_mu; std::deque<std::pair<std::uint32_t, std::vector<std::uint8_t>>> cross_tx_q; bool cross_tx_posted = false;
        static constexpr std::size_t kMaxPendingTunTx = 256;

        Impl(io::io_context& ctx, ServerSharedConfig sh, OpenVpnServerCallbacks cb, IpLeasePool p)
            : context(ctx), shared(std::move(sh)), callbacks(std::move(cb)), pool(std::move(p)), admitting_flag(!callbacks.start_paused) {}

        auto record_ctrl_stats(ServerClientSession const& sess, bool est, bool rekey, bool tok, bool exit_n) -> void {
            if (!est && !rekey && !exit_n) return;
            std::lock_guard lock(stats_mutex);
            if (est) { ++stats_data.handshakes_completed; if (sess.has_verified_peer_cert()) ++stats_data.mtls_verified_clients; stats_data.last_negotiated_cipher = sess.active_cipher(); stats_data.last_active_key_id = sess.active_key_id(); }
            if (rekey) { ++stats_data.rekeys_completed; if (tok) ++stats_data.auth_token_rekeys; stats_data.last_active_key_id = sess.active_key_id(); }
            if (exit_n) ++stats_data.exit_notifies_received;
        }
        auto record_outcome(ServerClientSession const& sess, SessionOutcome const& out, bool& notified) -> void {
            if (out.rx_ip) data_rx_packets.fetch_add(1, std::memory_order_relaxed);
            record_ctrl_stats(sess, out.just_established, out.rekey_promoted, out.rekey_used_auth_token, out.received_exit_notify);
            if (out.just_established && !notified) { notified = true; if (callbacks.on_client_connected) callbacks.on_client_connected(sess.peer_id(), sess.username(), sess.peer_cert_cn()); }
            if (out.rx_ip && callbacks.on_client_ip) callbacks.on_client_ip(sess.peer_id(), *out.rx_ip);
        }
        auto record_data_rx(ServerClientSession const& sess, DataRxResult const& dr) -> void {
            if (!dr.rx_ip.empty()) data_rx_packets.fetch_add(1, std::memory_order_relaxed);
            record_ctrl_stats(sess, false, dr.rekey_promoted, dr.rekey_used_auth_token, dr.received_exit_notify);
            if (!dr.rx_ip.empty() && callbacks.on_client_ip) callbacks.on_client_ip(sess.peer_id(), dr.rx_ip);
        }
        auto update_active_client_count() -> void { std::lock_guard lock(stats_mutex); stats_data.active_clients = udp_by_pid.size() + tcp_by_pid.size(); }
        auto release_and_notify(ServerClientSession& sess, bool was_notified) -> void {
            auto const pid = sess.peer_id();
            if (auto lease = sess.take_lease()) pool.release(*lease);
            if (was_notified && pid != 0 && callbacks.on_client_disconnected) callbacks.on_client_disconnected(pid);
        }
        auto stop_all_tcp_peers() noexcept -> void {
            std::vector<std::shared_ptr<TcpPeer>> peers; peers.reserve(tcp_by_pid.size() + tcp_pending.size());
            for (auto const& [pid, p] : tcp_by_pid) peers.push_back(p);
            for (auto const& p : tcp_pending) peers.push_back(p);
            for (auto const& p : peers) p->stop();
        }
        auto cancel_all_on_executor() noexcept -> void {
            stopped_flag.store(true, std::memory_order_release); stop_event.set(); udp_tx_event.set(); udp_timer.wake_unconditional();
            if (udp) udp->cancel();
            if (acceptor) acceptor->cancel();
            stop_all_tcp_peers();
        }
        auto endpoint_owned_by_other(ServerEndpointKey const& k, std::shared_ptr<UdpPeer> const& peer) const noexcept -> bool {
            auto it = udp_by_ep.find(k); auto pit = udp_pending_by_ep.find(k);
            return (it != udp_by_ep.end() && it->second != peer) || (pit != udp_pending_by_ep.end() && pit->second != peer);
        }
        auto try_udp_fast_send(io::endpoint const& dst, std::span<std::uint8_t const> pkt) noexcept -> platform::FastIoStatus {
            return (udp && udp->is_open() && platform::has_nonblock_udp_sendto())
                ? platform::try_sendto_nonblock(platform::to_socket_handle(udp->native_handle()), to_socket_peer(dst), std::as_bytes(pkt)).status
                : platform::FastIoStatus::unsupported;
        }
        auto enqueue_udp_tx(io::endpoint const& dst, std::vector<std::uint8_t> pkt) -> bool {
            if (stopped_flag.load(std::memory_order_relaxed)) return false;
            if (udp_tx_queue.empty() && !udp_tx_in_flight) {
                auto const st = try_udp_fast_send(dst, pkt);
                if (st == platform::FastIoStatus::ok) return true;
                if (st == platform::FastIoStatus::error) return false;
            }
            if (udp_tx_queue.size() >= 1024) return false;
            udp_tx_queue.emplace_back(dst, std::move(pkt)); udp_tx_event.set(); return true;
        }
        auto promote_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void {
            if (peer->registered || !peer->session.established() || !peer->session.has_lease() || endpoint_owned_by_other(peer->ep_key, peer)) return;
            if (auto it = udp_pending_by_ep.find(peer->ep_key); it != udp_pending_by_ep.end() && it->second == peer) udp_pending_by_ep.erase(it);
            udp_by_ep[peer->ep_key] = peer; udp_by_pid[peer->session.peer_id()] = peer; peer->registered = true; update_active_client_count();
        }
        auto remove_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void {
            auto const pid = peer->session.peer_id();
            if (auto it = udp_by_ep.find(peer->ep_key); it != udp_by_ep.end() && it->second == peer) udp_by_ep.erase(it);
            if (auto it = udp_pending_by_ep.find(peer->ep_key); it != udp_pending_by_ep.end() && it->second == peer) udp_pending_by_ep.erase(it);
            if (pid != 0) if (auto it = udp_by_pid.find(pid); it != udp_by_pid.end() && it->second == peer) udp_by_pid.erase(it);
            release_and_notify(peer->session, peer->connected_notified); update_active_client_count();
        }
        auto remove_tcp_peer(std::shared_ptr<TcpPeer> const& peer) -> void {
            auto const pid = peer->session.peer_id(); std::erase(tcp_pending, peer);
            if (pid != 0) if (auto it = tcp_by_pid.find(pid); it != tcp_by_pid.end() && it->second == peer) tcp_by_pid.erase(it);
            release_and_notify(peer->session, peer->connected_notified); update_active_client_count();
        }
        auto cleanup_udp_state() -> void {
            if (udp) { udp->close(); udp.reset(); }
            std::vector<std::shared_ptr<UdpPeer>> all; all.reserve(udp_by_pid.size() + udp_pending_by_ep.size());
            for (auto& [pid, p] : udp_by_pid) all.push_back(std::move(p));
            for (auto& [k, p] : udp_pending_by_ep) all.push_back(std::move(p));
            udp_by_pid.clear(); udp_by_ep.clear(); udp_pending_by_ep.clear(); udp_tx_queue.clear(); udp_tx_in_flight = false;
            for (auto const& p : all) release_and_notify(p->session, p->connected_notified);
            update_active_client_count();
        }
        template<class Fn> auto post_on_executor(Fn&& fn) -> bool {
            active_tasks.fetch_add(1, std::memory_order_acq_rel);
            try {
                capy::run_async(context.get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                    [](std::shared_ptr<Impl> s, std::decay_t<Fn> f) -> capy::task<> {
                        struct G { std::shared_ptr<Impl> imp; ~G() { imp->active_tasks.fetch_sub(1, std::memory_order_acq_rel); } } g{s};
                        f(*s); co_return;
                    }(shared_from_this(), std::forward<Fn>(fn)));
                return true;
            } catch (...) { active_tasks.fetch_sub(1, std::memory_order_acq_rel); return false; }
        }
        auto send_ip_to_peer_on_executor(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool {
            if (stopped_flag.load(std::memory_order_relaxed)) return false;
            auto const ms = now_ms();
            if (auto it = udp_by_pid.find(peer_id); it != udp_by_pid.end()) {
                if (udp_tx_queue.size() >= 1024) return false;
                auto& peer = *it->second;
                if (udp_tx_queue.empty() && !udp_tx_in_flight && platform::has_nonblock_udp_sendto() && ip_packet.size() <= 4096u - openvpn::kDataV2Overhead) {
                    std::array<std::uint8_t, 4096> wire{}; auto n = peer.session.seal_outgoing_ip_to(wire, ip_packet, ms); if (!n) return false;
                    auto const st = try_udp_fast_send(peer.remote, std::span(wire).first(*n));
                    if (st == platform::FastIoStatus::error) return false;
                    if (st != platform::FastIoStatus::ok) { udp_tx_queue.emplace_back(peer.remote, std::vector<std::uint8_t>(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(*n))); udp_tx_event.set(); }
                } else { auto sealed = peer.session.seal_outgoing_ip(ip_packet, ms); if (!sealed || !enqueue_udp_tx(peer.remote, std::move(*sealed))) return false; }
                data_tx_packets.fetch_add(1, std::memory_order_relaxed); return true;
            }
            if (auto it = tcp_by_pid.find(peer_id); it != tcp_by_pid.end()) {
                auto& tp = it->second; auto framed = (tp->closed || tp->draining_tx || tp->tx_queue.size() >= 512) ? std::nullopt : tp->session.seal_tcp_framed_ip(ip_packet, ms);
                if (!framed || !tp->enqueue_framed(std::move(*framed))) return false;
                data_tx_packets.fetch_add(1, std::memory_order_relaxed); return true;
            }
            return false;
        }
        auto trigger_rekey_on_executor(std::uint32_t peer_id) -> bool {
            if (stopped_flag.load(std::memory_order_relaxed)) return false;
            auto const ms = now_ms();
            if (auto it = udp_by_pid.find(peer_id); it != udp_by_pid.end()) { for (auto& pkt : it->second->session.initiate_soft_reset(ms).tx_wire) (void)enqueue_udp_tx(it->second->remote, std::move(pkt)); udp_timer.maybe_wake(true, std::nullopt); return true; }
            if (auto it = tcp_by_pid.find(peer_id); it != tcp_by_pid.end()) { for (auto const& tx : it->second->session.initiate_soft_reset(ms).tx_wire) (void)it->second->enqueue_wire(tx); it->second->timer.maybe_wake(true, std::nullopt); return true; }
            return false;
        }

        auto handle_udp_datagram(io::endpoint const& src, std::span<std::uint8_t const> wire, std::uint64_t ms) -> void {
            if (wire.empty() || !admitting_flag.load(std::memory_order_acquire)) return;
            if (static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu) == kDataV2Op) {
                if (wire.size() < openvpn::kDataV2Overhead) return;
                std::uint32_t const pid = (std::uint32_t(wire[1]) << 16) | (std::uint32_t(wire[2]) << 8) | wire[3];
                auto it = udp_by_pid.find(pid); if (it == udp_by_pid.end()) return;
                auto peer = it->second; auto const src_key = make_ep_key(src); bool const floated = (src_key != peer->ep_key);
                if (floated && endpoint_owned_by_other(src_key, peer)) return;
                peer->session.on_data_v2_dispatch(wire, ms, [&](DataRxResult const& dr) {
                    if (floated && dr.authenticated_rx && !endpoint_owned_by_other(src_key, peer)) {
                        if (auto oit = udp_by_ep.find(peer->ep_key); oit != udp_by_ep.end() && oit->second == peer) udp_by_ep.erase(oit);
                        peer->remote = src; peer->ep_key = src_key; udp_by_ep[src_key] = peer;
                    }
                    record_data_rx(peer->session, dr);
                    if (dr.closed) remove_udp_peer(peer);
                    udp_timer.maybe_wake(dr.rekey_promoted || dr.received_exit_notify || dr.closed, dr.closed ? std::nullopt : peer->session.next_deadline_ms(ms));
                });
                return;
            }
            auto key = make_ep_key(src); std::shared_ptr<UdpPeer> peer;
            if (auto it = udp_by_ep.find(key); it != udp_by_ep.end()) peer = it->second;
            else if (auto pit = udp_pending_by_ep.find(key); pit != udp_pending_by_ep.end()) peer = pit->second;
            else {
                if (!is_initial_client_reset(wire, shared.cfg.tls_auth_mode)) return;
                if (udp_pending_by_ep.size() >= kMaxPendingHandshakes) {
                    std::vector<std::shared_ptr<UdpPeer>> expired;
                    for (auto const& [pk, pp] : udp_pending_by_ep)
                        if (ms >= pp->session.created_ms() + ServerClientSession::kPendingHandshakeTimeoutMs) expired.push_back(pp);
                    for (auto const& ep : expired) remove_udp_peer(ep);
                    if (udp_pending_by_ep.size() >= kMaxPendingHandshakes) return;
                }
                std::uint64_t sid = 0; if (!platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) return;
                auto cand = std::make_shared<UdpPeer>(src, shared, pool, sid, ms);
                auto outcome = cand->session.on_wire_packet(wire, ms);
                if (!cand->session.handshake_started() || outcome.closed) return;
                udp_pending_by_ep[key] = cand;
                for (auto& pkt : outcome.tx_wire) (void)enqueue_udp_tx(cand->remote, std::move(pkt));
                udp_timer.maybe_wake(true, std::nullopt); return;
            }
            auto outcome = peer->session.on_wire_packet(wire, ms);
            promote_udp_peer(peer);
            for (auto& pkt : outcome.tx_wire) (void)enqueue_udp_tx(peer->remote, std::move(pkt));
            record_outcome(peer->session, outcome, peer->connected_notified);
            if (outcome.closed) remove_udp_peer(peer);
            udp_timer.maybe_wake(true, std::nullopt);
        }

        static auto stop_watcher(Impl* self) -> capy::task<capy::results<>> { (void)co_await self->stop_event.wait(); self->cancel_all_on_executor(); co_return capy::results<>{}; }
        static auto udp_rx_loop(Impl* self) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 4096> buf{};
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->udp && self->udp->is_open()) {
                io::endpoint src{}; auto [ec, n] = co_await self->udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
                if (ec) break;
                if (n > 0) self->handle_udp_datagram(src, std::span(buf).first(n), now_ms());
            }
            self->cancel_all_on_executor(); co_return capy::results<>{};
        }
        static auto udp_tx_loop(Impl* self) -> capy::task<capy::results<>> {
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->udp && self->udp->is_open()) {
                self->udp_tx_event.clear();
                if (self->udp_tx_queue.empty()) { auto [ec] = co_await self->udp_tx_event.wait(); if (ec) break; continue; }
                while (!self->udp_tx_queue.empty() && !self->stopped_flag.load(std::memory_order_relaxed) && self->udp && self->udp->is_open()) {
                    auto [dst, pkt] = std::move(self->udp_tx_queue.front()); self->udp_tx_queue.pop_front();
                    auto const st = self->try_udp_fast_send(dst, pkt);
                    if (st == platform::FastIoStatus::ok || st == platform::FastIoStatus::error) continue;
                    self->udp_tx_in_flight = true; struct TxG { bool& f; ~TxG() { f = false; } } g{self->udp_tx_in_flight};
                    auto [ec, n] = co_await self->udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), dst); (void)n;
                    if (ec && self->stopped_flag.load(std::memory_order_relaxed)) break;
                }
            }
            co_return capy::results<>{};
        }
        static auto udp_timer_loop(Impl* self) -> capy::task<capy::results<>> {
            while (!self->stopped_flag.load(std::memory_order_relaxed)) {
                self->udp_timer.begin_tick(); if (self->stopped_flag.load(std::memory_order_relaxed)) break;
                auto const ms = now_ms(); std::vector<std::shared_ptr<UdpPeer>> rm; std::optional<std::uint64_t> next;
                auto tick_peer = [&](std::shared_ptr<UdpPeer> const& peer) {
                    auto out = peer->session.tick(ms);
                    for (auto& pkt : out.tx_wire) (void)self->enqueue_udp_tx(peer->remote, std::move(pkt));
                    self->record_outcome(peer->session, out, peer->connected_notified);
                    if (out.closed) { rm.push_back(peer); return; }
                    if (auto dl = peer->session.next_deadline_ms(ms)) if (!next || *dl < *next) next = *dl;
                };
                for (auto& [pid, peer] : self->udp_by_pid) tick_peer(peer);
                for (auto& [ek, peer] : self->udp_pending_by_ep) tick_peer(peer);
                for (auto const& p : rm) self->remove_udp_peer(p);
                self->udp_timer.armed_ms = next;
                if (next) (void)co_await io::timeout(self->udp_timer.wake.wait(), Clock::now() + std::chrono::milliseconds(*next > ms ? (*next - ms) : 1u));
                else if (auto [ec] = co_await self->udp_timer.wake.wait(); ec) break;
            }
            co_return capy::results<>{};
        }
        static auto run_udp(std::shared_ptr<Impl> self) -> capy::task<> {
            struct G { std::shared_ptr<Impl> s; ~G() { s->cleanup_udp_state(); s->running_flag.store(false, std::memory_order_relaxed); s->active_tasks.fetch_sub(1, std::memory_order_acq_rel); } } g{self};
            (void)co_await capy::when_all(udp_rx_loop(self.get()), udp_tx_loop(self.get()), udp_timer_loop(self.get()), stop_watcher(self.get()));
        }
        static auto tcp_client_rx(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 4096> tmp{};
            while (!peer->closed && !peer->draining_tx && !self->stopped_flag.load(std::memory_order_relaxed)) {
                for (;;) {
                    auto dec = openvpn::decode_tcp_frame(std::span(peer->rx_buf).subspan(peer->rx_head));
                    if (!dec) { peer->stop(); co_return capy::results<>{}; }
                    if (!*dec) break;
                    auto pkt = std::move((*dec)->first); peer->rx_head += (*dec)->second;
                    if (peer->rx_head == peer->rx_buf.size()) { peer->rx_buf.clear(); peer->rx_head = 0; }
                    else if (peer->rx_head >= 4096 && peer->rx_head * 2 >= peer->rx_buf.size()) { peer->rx_buf.erase(peer->rx_buf.begin(), peer->rx_buf.begin() + static_cast<std::ptrdiff_t>(peer->rx_head)); peer->rx_head = 0; }
                    auto const ms = now_ms();
                    if (!pkt.empty() && static_cast<std::uint8_t>((pkt[0] >> 3) & 0x1fu) == kDataV2Op && pkt.size() >= openvpn::kDataV2Overhead) {
                        bool closed_now = false;
                        peer->session.on_data_v2_dispatch(pkt, ms, [&](DataRxResult const& dr) {
                            self->record_data_rx(peer->session, dr); closed_now = dr.closed;
                            if (!dr.closed) peer->timer.maybe_wake(dr.rekey_promoted || dr.received_exit_notify, peer->session.next_deadline_ms(ms));
                        });
                        if (closed_now) { peer->stop(); co_return capy::results<>{}; }
                    } else {
                        auto out = peer->session.on_wire_packet(pkt, ms);
                        if (!peer->registered && peer->session.established() && peer->session.has_lease()) {
                            auto sp = peer->shared_from_this(); std::erase(self->tcp_pending, sp);
                            self->tcp_by_pid[peer->session.peer_id()] = sp; peer->registered = true; self->update_active_client_count();
                        }
                        for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
                        self->record_outcome(peer->session, out, peer->connected_notified);
                        if (out.closed) { peer->begin_tx_drain(); co_return capy::results<>{}; }
                        peer->timer.maybe_wake(true, std::nullopt);
                    }
                }
                if (peer->rx_buf.size() - peer->rx_head > 65536) { peer->stop(); break; }
                auto [ec, n] = co_await peer->socket.read_some(capy::mutable_buffer(tmp.data(), tmp.size()));
                if (ec || n == 0) break;
                peer->rx_buf.insert(peer->rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            }
            if (!peer->draining_tx) peer->stop(); co_return capy::results<>{};
        }
        static auto tcp_client_tx(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            auto write_frame = [&](std::vector<std::uint8_t> const& frame, std::optional<Clock::time_point> dl) -> capy::task<bool> {
                for (std::span<std::uint8_t const> r = frame; !r.empty(); ) {
                    auto const eff_dl = dl ? dl : peer->drain_deadline;
                    auto [ec, n] = eff_dl ? co_await io::timeout(peer->socket.write_some(capy::const_buffer(r.data(), r.size())), *eff_dl) : co_await peer->socket.write_some(capy::const_buffer(r.data(), r.size()));
                    if (ec || n == 0 || n > r.size()) co_return false;
                    r = r.subspan(n);
                }
                co_return true;
            };
            while (!peer->closed && !self->stopped_flag.load(std::memory_order_relaxed)) {
                if (peer->draining_tx) {
                    auto const dl = peer->drain_deadline.value_or(Clock::now() + std::chrono::milliseconds(500));
                    bool all_written = true;
                    while (!peer->tx_queue.empty() && !peer->closed && !self->stopped_flag.load(std::memory_order_relaxed)) {
                        if (Clock::now() >= dl) { all_written = false; break; }
                        auto f = std::move(peer->tx_queue.front()); peer->tx_queue.pop_front();
                        if (!co_await write_frame(f, dl)) { all_written = false; break; }
                    }
                    if (all_written && !peer->closed && Clock::now() < dl) (void)peer->socket.shutdown(io::shutdown_send);
                    break;
                }
                peer->tx_event.clear();
                if (peer->tx_queue.empty()) { auto [ec] = co_await peer->tx_event.wait(); if (ec) break; continue; }
                auto f = std::move(peer->tx_queue.front()); peer->tx_queue.pop_front();
                if (!co_await write_frame(f, std::nullopt)) break;
            }
            peer->stop(); co_return capy::results<>{};
        }
        static auto tcp_client_timer(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            while (!peer->closed && !peer->draining_tx && !self->stopped_flag.load(std::memory_order_relaxed)) {
                peer->timer.begin_tick(); if (peer->closed || peer->draining_tx || self->stopped_flag.load(std::memory_order_relaxed)) break;
                auto const ms = now_ms(); auto out = peer->session.tick(ms);
                for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
                self->record_outcome(peer->session, out, peer->connected_notified);
                if (out.closed) { peer->begin_tx_drain(); break; }
                auto next = peer->session.next_deadline_ms(ms); peer->timer.armed_ms = next;
                if (next) (void)co_await io::timeout(peer->timer.wake.wait(), Clock::now() + std::chrono::milliseconds(*next > ms ? (*next - ms) : 1u));
                else if (auto [ec] = co_await peer->timer.wake.wait(); ec) break;
            }
            while (peer->draining_tx && !peer->closed && !self->stopped_flag.load(std::memory_order_relaxed) && peer->drain_deadline) {
                if (Clock::now() >= *peer->drain_deadline) { peer->stop(); break; }
                peer->timer.wake.clear();
                (void)co_await io::timeout(peer->timer.wake.wait(), *peer->drain_deadline);
            }
            co_return capy::results<>{};
        }
        static auto run_tcp_client(std::shared_ptr<Impl> self, std::shared_ptr<TcpPeer> peer) -> capy::task<> {
            struct G { std::shared_ptr<Impl> s; std::shared_ptr<TcpPeer> p; ~G() { p->socket.close(); s->remove_tcp_peer(p); s->active_tasks.fetch_sub(1, std::memory_order_acq_rel); } } g{self, peer};
            (void)co_await capy::when_all(tcp_client_rx(self.get(), peer.get()), tcp_client_tx(self.get(), peer.get()), tcp_client_timer(self.get(), peer.get()));
        }
        static auto tcp_accept_loop(std::shared_ptr<Impl> self) -> capy::task<capy::results<>> {
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->acceptor) {
                auto [ec, sock] = co_await self->acceptor->accept(); if (ec) break;
                if (!self->admitting_flag.load(std::memory_order_acquire)) { sock.close(); continue; }
                std::uint64_t sid = 0; if (!platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) { sock.close(); continue; }
                auto peer = std::make_shared<TcpPeer>(std::move(sock), self->shared, self->pool, sid, now_ms());
                if (self->tcp_pending.size() >= kMaxPendingHandshakes) { peer->socket.close(); continue; }
                self->tcp_pending.push_back(peer); self->active_tasks.fetch_add(1, std::memory_order_acq_rel);
                try { capy::run_async(self->context.get_executor(), self->stop_src.get_token(), []() noexcept {}, [peer](std::exception_ptr) noexcept { peer->stop(); })(run_tcp_client(self, peer)); }
                catch (...) { self->active_tasks.fetch_sub(1, std::memory_order_acq_rel); self->remove_tcp_peer(peer); peer->socket.close(); }
            }
            self->cancel_all_on_executor(); co_return capy::results<>{};
        }
        static auto run_tcp_accept(std::shared_ptr<Impl> self) -> capy::task<> {
            struct G { std::shared_ptr<Impl> s; ~G() { if (s->acceptor) { s->acceptor->close(); s->acceptor.reset(); } s->stop_all_tcp_peers(); s->running_flag.store(false, std::memory_order_relaxed); s->active_tasks.fetch_sub(1, std::memory_order_acq_rel); } } g{self};
            (void)co_await capy::when_all(tcp_accept_loop(self), stop_watcher(self.get()));
        }
    };

    OpenVpnServerHost::OpenVpnServerHost(std::shared_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
    OpenVpnServerHost::~OpenVpnServerHost() { stop(); }
    auto OpenVpnServerHost::create(corosio::io_context& context, config::OpenVpnServerEndpoint cfg, OpenVpnServerCallbacks callbacks) -> std::expected<std::shared_ptr<OpenVpnServerHost>, std::string> {
        auto loaded = load_server_shared_config(std::move(cfg), callbacks.issue_auth_token);
        if (!loaded) return std::unexpected(loaded.error());
        return std::shared_ptr<OpenVpnServerHost>(new OpenVpnServerHost(std::make_shared<Impl>(context, std::move(loaded->first), std::move(callbacks), std::move(loaded->second))));
    }
    auto OpenVpnServerHost::start() -> std::expected<std::uint16_t, std::string> {
        if (!impl_ || impl_->running_flag.load(std::memory_order_relaxed) || !quiesced()) return std::unexpected("OpenVPN server already running or draining");
        auto ep = make_listen_endpoint(impl_->shared.cfg); if (!ep) return std::unexpected(ep.error());
        impl_->udp_tx_queue.clear(); impl_->udp_tx_in_flight = false; impl_->stop_src = std::stop_source{}; impl_->stop_event.clear(); impl_->stopped_flag.store(false, std::memory_order_relaxed);
        config::ListenOptions lopts{};
        auto spawn = [&](auto task, auto on_fail) -> std::expected<void, std::string> {
            impl_->running_flag.store(true, std::memory_order_relaxed); impl_->active_tasks.fetch_add(1, std::memory_order_acq_rel);
            try { capy::run_async(impl_->context.get_executor(), impl_->stop_src.get_token(), []() noexcept {}, [imp = impl_](std::exception_ptr) noexcept { imp->stopped_flag.store(true, std::memory_order_release); imp->stop_src.request_stop(); })(std::move(task)); }
            catch (...) { impl_->active_tasks.fetch_sub(1, std::memory_order_acq_rel); impl_->running_flag.store(false, std::memory_order_relaxed); on_fail(); return std::unexpected("failed to spawn OpenVPN server loop"); }
            return {};
        };
        if (impl_->shared.cfg.transport == config::OpenVpnTransport::udp) {
            impl_->udp.emplace(impl_->context);
            if (auto err = open_and_bind_udp_listener(*impl_->udp, *ep, lopts, false)) { impl_->udp.reset(); return std::unexpected("OpenVPN UDP listen bind failed: " + err.message()); }
            auto const port = impl_->udp->local_endpoint().port(); impl_->bound_port_val.store(port, std::memory_order_relaxed);
            if (auto ok = spawn(Impl::run_udp(impl_), [&] { impl_->udp->close(); impl_->udp.reset(); }); !ok) return std::unexpected(ok.error());
            return port;
        }
        impl_->acceptor.emplace(impl_->context);
        if (auto err = open_and_bind_tcp_listener(*impl_->acceptor, *ep, lopts, false, false, true, false)) { impl_->acceptor.reset(); return std::unexpected("OpenVPN TCP listen bind failed: " + err.message()); }
        if (auto err = impl_->acceptor->listen()) { impl_->acceptor->close(); impl_->acceptor.reset(); return std::unexpected("OpenVPN TCP listen failed: " + err.message()); }
        auto const port = impl_->acceptor->local_endpoint().port(); impl_->bound_port_val.store(port, std::memory_order_relaxed);
        if (auto ok = spawn(Impl::run_tcp_accept(impl_), [&] { impl_->acceptor->close(); impl_->acceptor.reset(); }); !ok) return std::unexpected(ok.error());
        return port;
    }
    auto OpenVpnServerHost::send_ip_to_peer(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool {
        if (!impl_ || impl_->stopped_flag.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        if (impl_->context.get_executor().running_in_this_thread()) return impl_->send_ip_to_peer_on_executor(peer_id, ip_packet);
        if (!impl_->pool.has_peer(peer_id)) return false;
        bool need_post = false;
        { std::lock_guard lk(impl_->cross_tx_mu); if (impl_->stopped_flag.load(std::memory_order_acquire) || impl_->cross_tx_q.size() >= Impl::kMaxPendingTunTx) return false;
          impl_->cross_tx_q.emplace_back(peer_id, std::vector<std::uint8_t>(ip_packet.begin(), ip_packet.end())); if (!impl_->cross_tx_posted) { impl_->cross_tx_posted = true; need_post = true; } }
        if (need_post && !impl_->post_on_executor([](Impl& s) { std::deque<std::pair<std::uint32_t, std::vector<std::uint8_t>>> batch; { std::lock_guard lk(s.cross_tx_mu); s.cross_tx_posted = false; batch.swap(s.cross_tx_q); } for (auto const& [pid, pkt] : batch) (void)s.send_ip_to_peer_on_executor(pid, pkt); })) {
            std::lock_guard lk(impl_->cross_tx_mu); impl_->cross_tx_posted = false; return false;
        }
        return true;
    }
    auto OpenVpnServerHost::send_ip_packet(std::span<std::uint8_t const> ip_packet) -> bool { auto pid = impl_ ? impl_->pool.lookup_destination_peer(ip_packet) : std::nullopt; return pid && send_ip_to_peer(*pid, ip_packet); }
    auto OpenVpnServerHost::trigger_rekey(std::uint32_t peer_id) -> bool { return impl_ && !impl_->stopped_flag.load(std::memory_order_acquire) && (impl_->context.get_executor().running_in_this_thread() ? impl_->trigger_rekey_on_executor(peer_id) : (impl_->pool.has_peer(peer_id) && impl_->post_on_executor([peer_id](Impl& s) { (void)s.trigger_rekey_on_executor(peer_id); }))); }
    auto OpenVpnServerHost::set_admitting(bool admitting) noexcept -> void { if (impl_) impl_->admitting_flag.store(admitting, std::memory_order_release); }
    auto OpenVpnServerHost::stop() noexcept -> void {
        if (!impl_ || impl_->stopped_flag.exchange(true, std::memory_order_acq_rel)) return;
        { std::lock_guard lk(impl_->cross_tx_mu); impl_->cross_tx_q.clear(); }
        impl_->stop_src.request_stop();
        if (impl_->context.get_executor().running_in_this_thread()) impl_->cancel_all_on_executor();
        else (void)impl_->post_on_executor([](Impl& s) { s.cancel_all_on_executor(); });
    }
    auto OpenVpnServerHost::running() const noexcept -> bool { return impl_ && impl_->running_flag.load(std::memory_order_relaxed); }
    auto OpenVpnServerHost::quiesced() const noexcept -> bool { return !impl_ || impl_->active_tasks.load(std::memory_order_acquire) == 0; }
    auto OpenVpnServerHost::bound_port() const noexcept -> std::uint16_t { return impl_ ? impl_->bound_port_val.load(std::memory_order_relaxed) : 0; }
    auto OpenVpnServerHost::stats() const -> OpenVpnServerStats {
        if (!impl_) return {};
        OpenVpnServerStats snap{}; { std::lock_guard lock(impl_->stats_mutex); snap = impl_->stats_data; }
        snap.data_rx_packets = impl_->data_rx_packets.load(std::memory_order_relaxed); snap.data_tx_packets = impl_->data_tx_packets.load(std::memory_order_relaxed); return snap;
    }
}
