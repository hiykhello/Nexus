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
import config.endpoint_types;
import config.listen_types;
import platform.ip_address;
import platform.linux_random;
import openvpn.types;
import openvpn.wire;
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

        auto now_ms() noexcept -> std::uint64_t {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        }

        auto make_ep_key(io::endpoint const& ep) noexcept -> ServerEndpointKey {
            ServerEndpointKey k{.v6 = ep.address().is_v6(), .port = ep.port()};
            if (k.v6) { auto b = ep.address().to_v6().to_bytes(); std::ranges::copy(b, k.addr.begin()); }
            else { auto b = ep.address().to_v4().to_bytes(); std::ranges::copy(b, k.addr.begin()); }
            return k;
        }

        auto make_listen_endpoint(config::OpenVpnServerEndpoint const& cfg) -> std::expected<io::endpoint, std::string> {
            bool is_zero = std::ranges::all_of(cfg.listen_address, [](std::uint8_t b) { return b == 0; });
            if (is_zero && !cfg.listen_host.empty()) {
                auto p = platform::parse_ip_address(cfg.listen_host);
                if (!p) return std::unexpected("invalid OpenVPN server listen_host");
                if (p->size == 4) { io::ipv4_address::bytes_type b{}; std::ranges::copy(p->view(), b.begin()); return io::endpoint(io::ipv4_address(b), cfg.listen_port); }
                io::ipv6_address::bytes_type b{}; std::ranges::copy(p->view(), b.begin()); return io::endpoint(io::ipv6_address(b), cfg.listen_port);
            }
            if (cfg.listen_ipv6) { io::ipv6_address::bytes_type b{}; std::ranges::copy(cfg.listen_address, b.begin()); return io::endpoint(io::ipv6_address(b), cfg.listen_port); }
            io::ipv4_address::bytes_type b{}; std::copy_n(cfg.listen_address.begin(), 4, b.begin()); return io::endpoint(io::ipv4_address(b), cfg.listen_port);
        }

        struct UdpPeer {
            io::endpoint remote;
            ServerEndpointKey ep_key;
            ServerClientSession session;
            bool connected_notified = false;
            UdpPeer(io::endpoint r, ServerSharedConfig const& sh, ClientLease lease, std::uint64_t sid, std::uint64_t ms)
                : remote(r), ep_key(make_ep_key(r)), session(sh, lease, sid, ms) {}
        };

        struct TcpPeer : std::enable_shared_from_this<TcpPeer> {
            io::tcp_socket socket;
            ServerClientSession session;
            std::deque<std::vector<std::uint8_t>> tx_queue;
            capy::async_event tx_event, timer_wake;
            std::vector<std::uint8_t> rx_buf;
            std::size_t rx_head = 0;
            bool closed = false;
            bool connected_notified = false;
            std::atomic<bool> rekey_requested{false};

            TcpPeer(io::tcp_socket s, ServerSharedConfig const& sh, ClientLease lease, std::uint64_t sid, std::uint64_t ms)
                : socket(std::move(s)), session(sh, lease, sid, ms) {}

            auto enqueue_wire(std::span<std::uint8_t const> wire) -> bool {
                if (closed || tx_queue.size() >= 512) return false;
                auto framed = openvpn::encode_tcp_frame(wire);
                if (!framed) return false;
                tx_queue.push_back(std::move(*framed)); tx_event.set(); return true;
            }
            auto stop() noexcept -> void { if (closed) return; closed = true; tx_event.set(); timer_wake.set(); socket.cancel(); }
        };
    }

    struct OpenVpnServerHost::Impl : std::enable_shared_from_this<Impl> {
        io::io_context& context;
        ServerSharedConfig shared;
        OpenVpnServerCallbacks callbacks;
        IpLeasePool pool;

        std::optional<io::udp_socket> udp;
        std::optional<io::tcp_acceptor> acceptor;
        std::deque<std::pair<io::endpoint, std::vector<std::uint8_t>>> udp_tx_queue;
        capy::async_event udp_tx_event, udp_timer_wake;

        std::map<ServerEndpointKey, std::shared_ptr<UdpPeer>> udp_by_ep;
        std::map<std::uint32_t, std::shared_ptr<UdpPeer>> udp_by_pid;
        std::mutex tcp_peers_mutex;
        std::map<std::uint32_t, std::shared_ptr<TcpPeer>> tcp_by_pid;
        std::mutex rekey_mutex;
        std::vector<std::uint32_t> pending_udp_rekeys;

        mutable std::mutex stats_mutex;
        OpenVpnServerStats stats_data{};
        std::atomic<std::uint16_t> bound_port_val{0};
        std::atomic<bool> running_flag{false};
        std::atomic<bool> stopped_flag{false};
        std::atomic<std::size_t> active_tasks{0};

        Impl(io::io_context& ctx, ServerSharedConfig sh, OpenVpnServerCallbacks cb, IpLeasePool p)
            : context(ctx), shared(std::move(sh)), callbacks(std::move(cb)), pool(std::move(p)) {}

        auto record_outcome(ServerClientSession const& sess, SessionOutcome const& out, bool& notified) -> void {
            {
                std::lock_guard lock(stats_mutex);
                if (out.just_established) {
                    ++stats_data.handshakes_completed;
                    if (sess.has_verified_peer_cert()) ++stats_data.mtls_verified_clients;
                    stats_data.last_negotiated_cipher = sess.active_cipher();
                    stats_data.last_active_key_id = sess.active_key_id();
                }
                if (out.rekey_promoted) {
                    ++stats_data.rekeys_completed;
                    if (out.rekey_used_auth_token) ++stats_data.auth_token_rekeys;
                    stats_data.last_active_key_id = sess.active_key_id();
                }
                if (out.received_exit_notify) ++stats_data.exit_notifies_received;
                if (out.rx_ip) ++stats_data.data_rx_packets;
            }
            if (out.just_established && !notified) {
                notified = true;
                if (callbacks.on_client_connected) callbacks.on_client_connected(sess.peer_id(), sess.username(), sess.peer_cert_cn());
            }
            if (out.rx_ip && callbacks.on_client_ip) callbacks.on_client_ip(sess.peer_id(), *out.rx_ip);
        }
        auto update_active_client_count() -> void {
            std::size_t tcp_n = 0;
            { std::lock_guard lk(tcp_peers_mutex); tcp_n = tcp_by_pid.size(); }
            std::lock_guard lock(stats_mutex);
            stats_data.active_clients = udp_by_pid.size() + tcp_n;
        }
        auto enqueue_udp_tx(io::endpoint const& dst, std::vector<std::uint8_t> pkt) -> bool {
            if (stopped_flag.load(std::memory_order_relaxed) || udp_tx_queue.size() >= 1024) return false;
            udp_tx_queue.emplace_back(dst, std::move(pkt)); udp_tx_event.set(); return true;
        }
        auto remove_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void {
            auto const pid = peer->session.peer_id();
            bool const was_notified = peer->connected_notified;
            udp_by_ep.erase(peer->ep_key); udp_by_pid.erase(pid);
            pool.release(peer->session.lease()); update_active_client_count();
            if (was_notified && callbacks.on_client_disconnected) callbacks.on_client_disconnected(pid);
        }
        auto remove_tcp_peer(std::shared_ptr<TcpPeer> const& peer) -> void {
            auto const pid = peer->session.peer_id();
            bool const was_notified = peer->connected_notified;
            bool removed = false;
            { std::lock_guard lk(tcp_peers_mutex); if (auto it = tcp_by_pid.find(pid); it != tcp_by_pid.end() && it->second == peer) { tcp_by_pid.erase(it); removed = true; } }
            if (removed) { pool.release(peer->session.lease()); update_active_client_count(); if (was_notified && callbacks.on_client_disconnected) callbacks.on_client_disconnected(pid); }
        }

        auto handle_udp_datagram(io::endpoint const& src, std::span<std::uint8_t const> wire, std::uint64_t ms) -> void {
            if (wire.empty()) return;
            auto const op = static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu);
            std::shared_ptr<UdpPeer> peer;
            bool floated = false;
            if (op == static_cast<std::uint8_t>(openvpn::Opcode::data_v2) && wire.size() >= 4) {
                std::uint32_t const pid = (std::uint32_t(wire[1]) << 16) | (std::uint32_t(wire[2]) << 8) | wire[3];
                if (auto it = udp_by_pid.find(pid); it != udp_by_pid.end()) {
                    peer = it->second;
                    floated = (make_ep_key(src) != peer->ep_key);
                }
            } else {
                auto key = make_ep_key(src);
                if (auto it = udp_by_ep.find(key); it != udp_by_ep.end()) peer = it->second;
                else {
                    auto lease = pool.allocate();
                    if (!lease) return;
                    std::uint64_t sid = 0;
                    if (!platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) {
                        pool.release(*lease); return;
                    }
                    peer = std::make_shared<UdpPeer>(src, shared, *lease, sid, ms);
                    udp_by_ep[key] = peer;
                    udp_by_pid[lease->peer_id] = peer;
                    update_active_client_count();
                }
            }
            if (!peer) return;
            auto outcome = peer->session.on_wire_packet(wire, ms);
            if (floated && outcome.authenticated_rx) {
                auto new_k = make_ep_key(src);
                udp_by_ep.erase(peer->ep_key);
                peer->remote = src; peer->ep_key = new_k;
                udp_by_ep[new_k] = peer;
            }
            for (auto& pkt : outcome.tx_wire) (void)enqueue_udp_tx(peer->remote, std::move(pkt));
            record_outcome(peer->session, outcome, peer->connected_notified);
            if (outcome.closed) remove_udp_peer(peer);
            udp_timer_wake.set();
        }

        static auto udp_rx_loop(Impl* self) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 4096> buf{};
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->udp && self->udp->is_open()) {
                io::endpoint src{};
                auto [ec, n] = co_await self->udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
                if (ec) break;
                if (n > 0) self->handle_udp_datagram(src, std::span(buf).first(n), now_ms());
            }
            co_return capy::results<>{};
        }

        static auto udp_tx_loop(Impl* self) -> capy::task<capy::results<>> {
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->udp && self->udp->is_open()) {
                self->udp_tx_event.clear();
                if (self->udp_tx_queue.empty()) { auto [ec] = co_await self->udp_tx_event.wait(); if (ec) break; continue; }
                auto [dst, pkt] = std::move(self->udp_tx_queue.front());
                self->udp_tx_queue.pop_front();
                auto [ec, n] = co_await self->udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), dst);
                (void)n;
                if (ec && self->stopped_flag.load(std::memory_order_relaxed)) break;
            }
            co_return capy::results<>{};
        }

        static auto udp_timer_loop(Impl* self) -> capy::task<capy::results<>> {
            while (!self->stopped_flag.load(std::memory_order_relaxed)) {
                self->udp_timer_wake.clear();
                if (self->stopped_flag.load(std::memory_order_relaxed)) break;
                auto const ms = now_ms();
                std::vector<std::uint32_t> req_rekeys;
                { std::lock_guard lk(self->rekey_mutex); req_rekeys.swap(self->pending_udp_rekeys); }
                for (auto rpid : req_rekeys) {
                    if (auto it = self->udp_by_pid.find(rpid); it != self->udp_by_pid.end()) {
                        auto ro = it->second->session.initiate_soft_reset(ms);
                        for (auto& pkt : ro.tx_wire) (void)self->enqueue_udp_tx(it->second->remote, std::move(pkt));
                    }
                }
                std::vector<std::shared_ptr<UdpPeer>> to_remove;
                std::optional<std::uint64_t> next;
                for (auto& [pid, peer] : self->udp_by_pid) {
                    auto out = peer->session.tick(ms);
                    for (auto& pkt : out.tx_wire) (void)self->enqueue_udp_tx(peer->remote, std::move(pkt));
                    self->record_outcome(peer->session, out, peer->connected_notified);
                    if (out.closed) { to_remove.push_back(peer); continue; }
                    if (auto dl = peer->session.next_deadline_ms(ms)) { if (!next || *dl < *next) next = *dl; }
                }
                for (auto const& p : to_remove) self->remove_udp_peer(p);
                if (next) {
                    auto const wait_ms = *next > ms ? (*next - ms) : 1u;
                    (void)co_await io::timeout(self->udp_timer_wake.wait(), Clock::now() + std::chrono::milliseconds(wait_ms));
                } else if (auto [ec] = co_await self->udp_timer_wake.wait(); ec) break;
            }
            co_return capy::results<>{};
        }

        static auto run_udp(std::shared_ptr<Impl> self) -> capy::task<> {
            struct Guard {
                std::shared_ptr<Impl> s;
                ~Guard() {
                    if (s->udp) s->udp->close();
                    s->running_flag.store(false, std::memory_order_relaxed);
                    s->active_tasks.fetch_sub(1, std::memory_order_acq_rel);
                }
            } guard{self};
            (void)co_await capy::when_all(udp_rx_loop(self.get()), udp_tx_loop(self.get()), udp_timer_loop(self.get()));
        }

        static auto tcp_client_rx(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 4096> tmp{};
            while (!peer->closed && !self->stopped_flag.load(std::memory_order_relaxed)) {
                for (;;) {
                    auto dec = openvpn::decode_tcp_frame(std::span(peer->rx_buf).subspan(peer->rx_head));
                    if (!dec) { peer->stop(); co_return capy::results<>{}; }
                    if (!*dec) break;
                    auto pkt = std::move((*dec)->first);
                    peer->rx_head += (*dec)->second;
                    if (peer->rx_head == peer->rx_buf.size()) { peer->rx_buf.clear(); peer->rx_head = 0; }
                    else if (peer->rx_head >= 4096 && peer->rx_head * 2 >= peer->rx_buf.size()) {
                        peer->rx_buf.erase(peer->rx_buf.begin(), peer->rx_buf.begin() + static_cast<std::ptrdiff_t>(peer->rx_head));
                        peer->rx_head = 0;
                    }
                    auto out = peer->session.on_wire_packet(pkt, now_ms());
                    for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
                    self->record_outcome(peer->session, out, peer->connected_notified);
                    peer->timer_wake.set();
                    if (out.closed) { peer->stop(); co_return capy::results<>{}; }
                }
                if (peer->rx_buf.size() - peer->rx_head > 65536) { peer->stop(); break; }
                auto [ec, n] = co_await peer->socket.read_some(capy::mutable_buffer(tmp.data(), tmp.size()));
                if (ec || n == 0) break;
                peer->rx_buf.insert(peer->rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            }
            peer->stop();
            co_return capy::results<>{};
        }

        static auto tcp_client_tx(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            while (!peer->closed && !self->stopped_flag.load(std::memory_order_relaxed)) {
                peer->tx_event.clear();
                if (peer->tx_queue.empty()) { auto [ec] = co_await peer->tx_event.wait(); if (ec) break; continue; }
                auto frame = std::move(peer->tx_queue.front());
                peer->tx_queue.pop_front();
                bool ok = true;
                for (std::span<std::uint8_t const> rest = frame; !rest.empty(); ) {
                    auto [ec, n] = co_await peer->socket.write_some(capy::const_buffer(rest.data(), rest.size()));
                    if (ec || n == 0 || n > rest.size()) { ok = false; break; }
                    rest = rest.subspan(n);
                }
                if (!ok) break;
            }
            peer->stop();
            co_return capy::results<>{};
        }

        static auto tcp_client_timer(Impl* self, TcpPeer* peer) -> capy::task<capy::results<>> {
            while (!peer->closed && !self->stopped_flag.load(std::memory_order_relaxed)) {
                peer->timer_wake.clear();
                if (peer->closed || self->stopped_flag.load(std::memory_order_relaxed)) break;
                auto const ms = now_ms();
                if (peer->rekey_requested.exchange(false, std::memory_order_acq_rel)) {
                    auto ro = peer->session.initiate_soft_reset(ms);
                    for (auto const& tx : ro.tx_wire) (void)peer->enqueue_wire(tx);
                }
                auto out = peer->session.tick(ms);
                for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
                self->record_outcome(peer->session, out, peer->connected_notified);
                if (out.closed) { peer->stop(); break; }
                if (auto next = peer->session.next_deadline_ms(ms)) {
                    auto const wait_ms = *next > ms ? (*next - ms) : 1u;
                    (void)co_await io::timeout(peer->timer_wake.wait(), Clock::now() + std::chrono::milliseconds(wait_ms));
                } else if (auto [ec] = co_await peer->timer_wake.wait(); ec) break;
            }
            co_return capy::results<>{};
        }

        static auto run_tcp_client(std::shared_ptr<Impl> self, std::shared_ptr<TcpPeer> peer) -> capy::task<> {
            struct Guard {
                std::shared_ptr<Impl> s; std::shared_ptr<TcpPeer> p;
                ~Guard() { p->socket.close(); s->remove_tcp_peer(p); s->active_tasks.fetch_sub(1, std::memory_order_acq_rel); }
            } guard{self, peer};
            (void)co_await capy::when_all(tcp_client_rx(self.get(), peer.get()), tcp_client_tx(self.get(), peer.get()),
                                          tcp_client_timer(self.get(), peer.get()));
        }

        static auto run_tcp_accept(std::shared_ptr<Impl> self) -> capy::task<> {
            struct Guard {
                std::shared_ptr<Impl> s;
                ~Guard() { if (s->acceptor) s->acceptor->close(); s->running_flag.store(false, std::memory_order_relaxed); s->active_tasks.fetch_sub(1, std::memory_order_acq_rel); }
            } guard{self};
            while (!self->stopped_flag.load(std::memory_order_relaxed) && self->acceptor) {
                auto [ec, sock] = co_await self->acceptor->accept();
                if (ec) break;
                auto lease = self->pool.allocate();
                std::uint64_t sid = 0;
                if (!lease || !platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) {
                    if (lease) self->pool.release(*lease);
                    sock.close(); continue;
                }
                auto peer = std::make_shared<TcpPeer>(std::move(sock), self->shared, *lease, sid, now_ms());
                { std::lock_guard lk(self->tcp_peers_mutex); self->tcp_by_pid[lease->peer_id] = peer; }
                self->update_active_client_count();
                self->active_tasks.fetch_add(1, std::memory_order_acq_rel);
                try {
                    capy::run_async(self->context.get_executor(), []() noexcept {},
                        [peer](std::exception_ptr) noexcept { peer->stop(); })(run_tcp_client(self, peer));
                } catch (...) {
                    self->active_tasks.fetch_sub(1, std::memory_order_acq_rel);
                    self->remove_tcp_peer(peer); peer->socket.close();
                }
            }
        }
    };

    OpenVpnServerHost::OpenVpnServerHost(std::shared_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
    OpenVpnServerHost::~OpenVpnServerHost() { stop(); }

    auto OpenVpnServerHost::create(corosio::io_context& context, config::OpenVpnServerEndpoint cfg,
                                   OpenVpnServerCallbacks callbacks) -> std::expected<std::shared_ptr<OpenVpnServerHost>, std::string> {
        auto loaded = load_server_shared_config(std::move(cfg), callbacks.issue_auth_token);
        if (!loaded) return std::unexpected(loaded.error());
        auto impl = std::make_shared<Impl>(context, std::move(loaded->first), std::move(callbacks), std::move(loaded->second));
        return std::shared_ptr<OpenVpnServerHost>(new OpenVpnServerHost(std::move(impl)));
    }

    auto OpenVpnServerHost::start() -> std::expected<std::uint16_t, std::string> {
        if (!impl_ || impl_->running_flag.load(std::memory_order_relaxed))
            return std::unexpected("OpenVPN server already running");
        auto ep = make_listen_endpoint(impl_->shared.cfg);
        if (!ep) return std::unexpected(ep.error());
        impl_->stopped_flag.store(false, std::memory_order_relaxed);
        config::ListenOptions lopts{};

        auto spawn_listener = [&](auto task, auto on_fail) -> std::expected<void, std::string> {
            impl_->running_flag.store(true, std::memory_order_relaxed);
            impl_->active_tasks.fetch_add(1, std::memory_order_acq_rel);
            try {
                capy::run_async(impl_->context.get_executor(), []() noexcept {},
                    [imp = impl_](std::exception_ptr) noexcept { imp->stopped_flag.store(true); })(std::move(task));
            } catch (...) {
                impl_->active_tasks.fetch_sub(1, std::memory_order_acq_rel);
                impl_->running_flag.store(false, std::memory_order_relaxed);
                on_fail();
                return std::unexpected("failed to spawn OpenVPN server loop");
            }
            return {};
        };
        if (impl_->shared.cfg.transport == config::OpenVpnTransport::udp) {
            impl_->udp.emplace(impl_->context);
            if (auto err = open_and_bind_udp_listener(*impl_->udp, *ep, lopts, false)) {
                impl_->udp.reset(); return std::unexpected("OpenVPN UDP listen bind failed: " + err.message());
            }
            auto const port = impl_->udp->local_endpoint().port();
            impl_->bound_port_val.store(port, std::memory_order_relaxed);
            if (auto ok = spawn_listener(Impl::run_udp(impl_), [&] { impl_->udp->close(); impl_->udp.reset(); }); !ok)
                return std::unexpected(ok.error());
            return port;
        }
        impl_->acceptor.emplace(impl_->context);
        if (auto err = open_and_bind_tcp_listener(*impl_->acceptor, *ep, lopts, false, false, true, false)) {
            impl_->acceptor.reset(); return std::unexpected("OpenVPN TCP listen bind failed: " + err.message());
        }
        if (auto err = impl_->acceptor->listen()) {
            impl_->acceptor->close(); impl_->acceptor.reset();
            return std::unexpected("OpenVPN TCP listen failed: " + err.message());
        }
        auto const port = impl_->acceptor->local_endpoint().port();
        impl_->bound_port_val.store(port, std::memory_order_relaxed);
        if (auto ok = spawn_listener(Impl::run_tcp_accept(impl_), [&] { impl_->acceptor->close(); impl_->acceptor.reset(); }); !ok)
            return std::unexpected(ok.error());
        return port;
    }

    auto OpenVpnServerHost::send_ip_to_peer(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool {
        if (!impl_ || impl_->stopped_flag.load(std::memory_order_relaxed)) return false;
        auto const ms = now_ms();
        if (auto it = impl_->udp_by_pid.find(peer_id); it != impl_->udp_by_pid.end()) {
            auto sealed = it->second->session.seal_outgoing_ip(ip_packet, ms);
            if (!sealed || !impl_->enqueue_udp_tx(it->second->remote, std::move(*sealed))) return false;
            std::lock_guard lock(impl_->stats_mutex); ++impl_->stats_data.data_tx_packets; return true;
        }
        std::shared_ptr<TcpPeer> tcp_peer;
        { std::lock_guard lk(impl_->tcp_peers_mutex); if (auto it = impl_->tcp_by_pid.find(peer_id); it != impl_->tcp_by_pid.end()) tcp_peer = it->second; }
        if (tcp_peer) {
            auto sealed = tcp_peer->session.seal_outgoing_ip(ip_packet, ms);
            if (!sealed || !tcp_peer->enqueue_wire(*sealed)) return false;
            std::lock_guard lock(impl_->stats_mutex); ++impl_->stats_data.data_tx_packets; return true;
        }
        return false;
    }

    auto OpenVpnServerHost::send_ip_packet(std::span<std::uint8_t const> ip_packet) -> bool {
        if (!impl_) return false;
        auto pid = impl_->pool.lookup_destination_peer(ip_packet);
        return pid && send_ip_to_peer(*pid, ip_packet);
    }

    auto OpenVpnServerHost::trigger_rekey(std::uint32_t peer_id) -> bool {
        if (!impl_ || impl_->stopped_flag.load(std::memory_order_relaxed)) return false;
        if (impl_->shared.cfg.transport == config::OpenVpnTransport::udp) {
            { std::lock_guard lk(impl_->rekey_mutex); impl_->pending_udp_rekeys.push_back(peer_id); }
            impl_->udp_timer_wake.set(); return true;
        }
        std::shared_ptr<TcpPeer> tcp_peer;
        { std::lock_guard lk(impl_->tcp_peers_mutex); if (auto it = impl_->tcp_by_pid.find(peer_id); it != impl_->tcp_by_pid.end()) tcp_peer = it->second; }
        if (!tcp_peer) return false;
        tcp_peer->rekey_requested.store(true, std::memory_order_release);
        tcp_peer->timer_wake.set(); return true;
    }

    auto OpenVpnServerHost::stop() noexcept -> void {
        if (!impl_ || impl_->stopped_flag.exchange(true, std::memory_order_acq_rel)) return;
        impl_->udp_tx_event.set(); impl_->udp_timer_wake.set();
        if (impl_->udp) impl_->udp->cancel();
        if (impl_->acceptor) impl_->acceptor->cancel();
        std::vector<std::shared_ptr<TcpPeer>> peers;
        { std::lock_guard lk(impl_->tcp_peers_mutex); for (auto const& [pid, p] : impl_->tcp_by_pid) peers.push_back(p); }
        for (auto const& p : peers) p->stop();
    }
    auto OpenVpnServerHost::running() const noexcept -> bool { return impl_ && impl_->running_flag.load(std::memory_order_relaxed); }
    auto OpenVpnServerHost::quiesced() const noexcept -> bool { return !impl_ || impl_->active_tasks.load(std::memory_order_acquire) == 0; }
    auto OpenVpnServerHost::bound_port() const noexcept -> std::uint16_t { return impl_ ? impl_->bound_port_val.load(std::memory_order_relaxed) : 0; }
    auto OpenVpnServerHost::stats() const -> OpenVpnServerStats {
        if (!impl_) return {};
        std::lock_guard lock(impl_->stats_mutex); return impl_->stats_data;
    }
}
