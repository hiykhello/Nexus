// Event-driven zero-poll OpenVPN UDP/TCP transport and live soft-reset implementation.
module;
#include <boost/capy/buffers.hpp>
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
#include <boost/corosio/udp_socket.hpp>

module relay;
import std;
import crypto;
import platform.linux_random;
import platform.socket_fast_io;
import tls.profiles;
import tls.client_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;
import openvpn.mssfix;
import capy;
import corosio;
import relay.l3_mux;
import relay.endpoints.vpn_dns_registry;
import :openvpn_rekey;
import :openvpn_transport;

namespace relay::ovpn_detail {
    HostState::HostState(io::io_context& ctx, config::OpenVpnClientEndpoint const& c, tls::ShapedClientProfile const& t,
                         std::string const& pw, std::optional<std::array<std::uint8_t, 256>> const& static_key,
                         std::optional<openvpn::TlsCryptV2ClientKey> const& v2_key,
                         platform::SocketBinding b, TunnelFactory const* d)
        : context(ctx), cfg(c), tls(t), password(pw), static_key_ref(static_key), v2_key_ref(v2_key),
          allowed_ciphers(build_allowed_ciphers(c)), binding(std::move(b)), via(d),
          exit_notify_count(c.explicit_exit_notify),
          mss_v4_cap(effective_mss_v4_cap(c.mss_fix)),
          dns_key(endpoints::endpoint_dns_key(c.l3.interface_name, c.server_name, c.host)),
          active_cipher(allowed_ciphers.empty() ? openvpn::Cipher::aes_256_gcm : allowed_ciphers.front()),
          ping_s(c.keepalive_s), ping_restart_s(c.keepalive_timeout_s),
          mux(L3Endpoint{c.has_v4, c.local_v4, c.has_v6, c.local_v6, c.l3.mtu}, &HostState::send_ip, this),
          use_tcp(c.transport == config::OpenVpnTransport::tcp || d != nullptr) {
        init_control_codec();
    }

    HostState::~HostState() {
        if (!reneg_password.empty()) {
            crypto::cleanse(std::span<std::uint8_t>(
                reinterpret_cast<std::uint8_t*>(reneg_password.data()), reneg_password.size()));
        }
        reneg.reset();
        if (dns_gen != 0) endpoints::clear_vpn_dns_if_generation(dns_key, dns_gen);
    }

    auto HostState::consume_tcp_rx(std::size_t n) -> void {
        tcp_rx_head += n;
        if (tcp_rx_head == tcp_rx_buf.size()) { tcp_rx_buf.clear(); tcp_rx_head = 0; }
        else if (tcp_rx_head >= 4096 && tcp_rx_head * 2 >= tcp_rx_buf.size()) {
            tcp_rx_buf.erase(tcp_rx_buf.begin(), tcp_rx_buf.begin() + static_cast<std::ptrdiff_t>(tcp_rx_head));
            tcp_rx_head = 0;
        }
    }

    auto HostState::init_control_codec() -> void {
        tls_auth = openvpn::TlsAuthCodec{};
        tls_crypt = openvpn::TlsCryptCodec{};
        tls_crypt_v2 = openvpn::TlsCryptV2ClientCodec{};
        ctrl_codec_failed = false;
        session_epoch_s = static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) {
            ctrl_codec_failed = !v2_key_ref || !tls_crypt_v2.init(*v2_key_ref);
        } else if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt) {
            ctrl_codec_failed = !static_key_ref || !tls_crypt.init(*static_key_ref, false);
        } else if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_auth) {
            auto kd = cfg.key_direction == 0 ? openvpn::KeyDirection::client_0
                : (cfg.key_direction == 1 ? openvpn::KeyDirection::client_1
                                          : openvpn::KeyDirection::bidirectional);
            ctrl_codec_failed = !static_key_ref || !tls_auth.init(*static_key_ref, kd, false, cfg.tls_auth_sha1);
        }
    }

    auto HostState::tx_push(std::vector<std::uint8_t> pkt) noexcept -> bool {
        if (tx_ring.full()) return false;
        tx_slots[tx_ring.tail()] = std::move(pkt);
        tx_ring.commit();
        return true;
    }

    auto HostState::enqueue_wire_packet(std::vector<std::uint8_t> pkt) -> bool {
        if (stopped) return false;
        if (use_tcp) {
            auto framed = openvpn::encode_tcp_frame(pkt);
            if (!framed || !tx_push(std::move(*framed))) return false;
        } else if (!tx_push(std::move(pkt))) return false;
        tx_event.set();
        timer_wake.set();
        return true;
    }

    auto HostState::encode_ctrl(openvpn::ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (ctrl_codec_failed) return std::unexpected("OpenVPN control codec not initialized");
        auto plain = openvpn::encode_control_packet(pkt);
        if (!plain) return plain;
        if (tls_crypt_v2.active()) return tls_crypt_v2.wrap(*plain, session_epoch_s);
        if (tls_crypt.active()) return tls_crypt.wrap(*plain, session_epoch_s);
        if (tls_auth.active()) return tls_auth.wrap(*plain, session_epoch_s);
        return plain;
    }

    auto HostState::decode_ctrl(std::span<std::uint8_t const> wire) -> std::expected<openvpn::ControlPacket, std::string> {
        if (ctrl_codec_failed) return std::unexpected("OpenVPN control codec not initialized");
        if (tls_crypt_v2.active()) {
            auto plain = tls_crypt_v2.unwrap(wire);
            return plain ? openvpn::decode_control_packet(*plain) : std::unexpected(plain.error());
        }
        if (tls_crypt.active()) {
            auto plain = tls_crypt.unwrap(wire);
            return plain ? openvpn::decode_control_packet(*plain) : std::unexpected(plain.error());
        }
        if (tls_auth.active()) {
            auto plain = tls_auth.unwrap(wire);
            return plain ? openvpn::decode_control_packet(*plain) : std::unexpected(plain.error());
        }
        return openvpn::decode_control_packet(wire);
    }

    auto HostState::enqueue_ctrl(openvpn::ControlPacket const& pkt) -> bool {
        auto w = encode_ctrl(pkt);
        return w && enqueue_wire_packet(std::move(*w));
    }

    auto HostState::send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
        auto* h = static_cast<HostState*>(ctx);
        if (h->stopped || !h->data.ready()) return false;
        std::expected<std::vector<std::uint8_t>, std::string> sealed = std::unexpected(std::string{});
        if (h->mss_v4_cap > 0 && pkt.size() >= 40 && ((pkt[0] >> 4) == 4 || (pkt[0] >> 4) == 6)) {
            std::vector<std::uint8_t> mut(pkt.begin(), pkt.end());
            (void)openvpn::mssfix_clamp_for_ipv4_budget(mut, h->mss_v4_cap);
            sealed = h->data.seal_data_v2(mut);
        } else {
            sealed = h->data.seal_data_v2(pkt);
        }
        if (!sealed) return false;
        auto const ms = now_ms();
        h->last_tx_ms = ms;
        bool ok = h->enqueue_wire_packet(std::move(*sealed));
        if (ok && h->ctrl && h->reneg.phase == RenegState::Phase::idle && h->ctrl->should_trigger_soft_reset(h->data, ms))
            h->start_client_soft_reset(ms);
        return ok;
    }

    auto HostState::send_wire(std::span<std::uint8_t const> pkt) -> capy::task<bool> {
        if (stopped) co_return false;
        if (!use_tcp) {
            if (!udp || !udp->is_open()) co_return false;
            auto [ec, n] = co_await udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), udp_target);
            co_return !ec && n == pkt.size();
        }
        auto framed = openvpn::encode_tcp_frame(pkt);
        if (!framed) co_return false;
        if (detour_tunnel) co_return co_await detour_tunnel->send(*framed);
        if (!tcp || !tcp->is_open()) co_return false;
        std::span<std::uint8_t const> rest = *framed;
        while (!rest.empty()) {
            auto [ec, n] = co_await tcp->write_some(capy::const_buffer(rest.data(), rest.size()));
            if (ec || n == 0 || n > rest.size()) co_return false;
            rest = rest.subspan(n);
        }
        co_return true;
    }

    auto HostState::recv_wire(Clock::time_point deadline) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
        if (!use_tcp) {
            if (!udp || !udp->is_open()) co_return std::nullopt;
            std::array<std::uint8_t, 4096> buf{};
            while (!stopped && Clock::now() < deadline) {
                io::endpoint src{};
                auto [ec, n] = co_await io::timeout(
                    udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src), deadline);
                if (ec) co_return std::nullopt;
                if (n > 0 && endpoints_match(src, udp_target))
                    co_return std::vector<std::uint8_t>(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
            }
            co_return std::nullopt;
        }
        for (;;) {
            auto dec = openvpn::decode_tcp_frame(std::span(tcp_rx_buf).subspan(tcp_rx_head));
            if (!dec) co_return std::nullopt;
            if (*dec) { auto pkt = std::move((*dec)->first); consume_tcp_rx((*dec)->second); co_return pkt; }
            if (tcp_rx_buf.size() - tcp_rx_head > 65536 || stopped || Clock::now() >= deadline) co_return std::nullopt;
            std::array<std::uint8_t, 4096> tmp{};
            if (detour_tunnel) {
                auto r = co_await detour_tunnel->read(tmp);
                if (!r || *r == 0) co_return std::nullopt;
                tcp_rx_buf.insert(tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(*r));
            } else if (tcp && tcp->is_open()) {
                auto [ec, n] = co_await io::timeout(tcp->read_some(capy::mutable_buffer(tmp.data(), tmp.size())), deadline);
                if (ec || n == 0) co_return std::nullopt;
                tcp_rx_buf.insert(tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            } else co_return std::nullopt;
        }
    }

    auto HostState::send_ctrl_packets(std::vector<openvpn::ControlPacket> const& pkts) -> capy::task<bool> {
        for (auto const& p : pkts) {
            auto w = encode_ctrl(p);
            if (!w || !co_await send_wire(*w)) co_return false;
        }
        co_return true;
    }

    auto HostState::pump_app_send(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::span<std::uint8_t const> msg) -> capy::task<bool> {
        if (!app.send(msg)) co_return false;
        while (!app.pending_output().empty()) {
            auto out = app.pending_output();
            std::size_t n = out.size();
            auto pkts = ch.enqueue_tls_bytes(out, now_ms());
            if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !app.written(n)) co_return false;
        }
        co_return true;
    }

    auto HostState::pump_app_recv(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::vector<std::uint8_t>& tls_rx,
                                  std::vector<std::uint8_t>& plain_out, Clock::time_point dl) -> capy::task<bool> {
        std::size_t const before = plain_out.size();
        for (;;) {
            if (stopped || Clock::now() >= dl) co_return false;
            while (!tls_rx.empty()) {
                auto fed = app.feed(tls_rx);
                if (!fed) co_return false;
                tls_rx.erase(tls_rx.begin(), tls_rx.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
                while (!app.pending_output().empty()) {
                    auto out = app.pending_output();
                    std::size_t n = out.size();
                    auto pkts = ch.enqueue_tls_bytes(out, now_ms());
                    if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !app.written(n)) co_return false;
                }
                if (fed->event && fed->event->kind == tls::ApplicationEventKind::data)
                    plain_out.insert(plain_out.end(), fed->event->data.begin(), fed->event->data.end());
                else if (fed->event && (fed->event->kind == tls::ApplicationEventKind::close_notify ||
                                        fed->event->kind == tls::ApplicationEventKind::fatal_alert))
                    co_return false;
                if (!fed->consumed) break;
            }
            if (plain_out.size() > before) co_return true;
            auto slice_dl = std::min(dl, Clock::now() + std::chrono::milliseconds(400));
            auto pkt = co_await recv_wire(slice_dl);
            if (!pkt) {
                if (Clock::now() >= dl) co_return false;
                if (!co_await send_ctrl_packets(ch.retransmit_due(now_ms(), 350))) co_return false;
                continue;
            }
            auto cp = decode_ctrl(*pkt);
            if (!cp) continue;
            auto tls_chunk = ch.on_packet(*cp, now_ms());
            if (!tls_chunk) co_return false;
            if (auto ack = ch.take_ack()) {
                auto aw = encode_ctrl(*ack);
                if (!aw || !co_await send_wire(*aw)) co_return false;
            }
            tls_rx.insert(tls_rx.end(), tls_chunk->begin(), tls_chunk->end());
        }
    }

    auto HostState::handle_wire_data(std::span<std::uint8_t const> wire, std::uint64_t ms) -> void {
        if (wire.empty()) return;
        auto op = static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu);
        if (op == static_cast<std::uint8_t>(openvpn::Opcode::data_v2)) {
            auto plain = data.open_data_v2(wire, ms);
            if (!plain) return;
            if (plain->size() >= openvpn::occ_magic.size() &&
                std::ranges::equal(std::span(*plain).first<16>(), openvpn::occ_magic)) {
                if (plain->size() >= 17 && (*plain)[16] == 5) { stop(); return; }
                last_rx_ms = ms; return;
            }
            last_rx_ms = ms;
            if (plain->size() == openvpn::ping_magic.size() && std::ranges::equal(*plain, openvpn::ping_magic)) return;
            if (mss_v4_cap > 0) (void)openvpn::mssfix_clamp_for_ipv4_budget(*plain, mss_v4_cap);
            mux.on_ip_packet(*plain, ms);
            timer_wake.set();
            if (ctrl && reneg.phase == RenegState::Phase::idle && ctrl->should_trigger_soft_reset(data, ms))
                start_client_soft_reset(ms);
            return;
        }
        auto cp = decode_ctrl(wire);
        if (!cp || !ctrl) return;
        auto chunk = ctrl->on_packet(*cp, ms);
        if (!chunk) return;
        if (auto ack = ctrl->take_ack()) (void)enqueue_ctrl(*ack);
        if (auto peer_kid = ctrl->consume_peer_soft_reset()) {
            if (auto rep = ctrl->make_soft_reset_reply(ms)) (void)enqueue_ctrl(*rep);
            if (begin_reneg_tls(*peer_kid, true, ms)) pump_reneg(ms);
            return;
        }
        if (reneg.phase == RenegState::Phase::wait_reset_reply &&
            ((cp->opcode == openvpn::Opcode::control_soft_reset_v1 && cp->key_id == reneg.new_key_id) ||
             (cp->opcode == openvpn::Opcode::ack_v1 && cp->key_id == reneg.new_key_id && !ctrl->has_unacked()))) {
            if (begin_reneg_tls(reneg.new_key_id, false, ms)) pump_reneg(ms);
            return;
        }
        if (reneg.phase != RenegState::Phase::idle) {
            if (!chunk->empty()) reneg.tls_rx.insert(reneg.tls_rx.end(), chunk->begin(), chunk->end());
            pump_reneg(ms);
        }
    }

    auto HostState::udp_rx_loop(HostState* h) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> buf{};
        while (!h->stopped && !h->stop_src.stop_requested() && h->udp && h->udp->is_open()) {
            io::endpoint src{};
            auto [ec, n] = co_await h->udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
            if (ec) break;
            if (n > 0 && endpoints_match(src, h->udp_target)) h->handle_wire_data(std::span(buf).first(n), now_ms());
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::udp_tx_loop(HostState* h) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested() && h->udp && h->udp->is_open()) {
            h->tx_event.clear();
            if (h->tx_ring.empty()) { auto [ec] = co_await h->tx_event.wait(); if (ec) break; continue; }
            auto const idx = h->tx_ring.front();
            auto pkt = std::move(h->tx_slots[idx]);
            h->tx_ring.consume();
            auto [ec, n] = co_await h->udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), h->udp_target);
            (void)n;
            if (ec) break;
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::tcp_rx_loop(HostState* h) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> tmp{};
        while (!h->stopped && !h->stop_src.stop_requested()) {
            for (;;) {
                auto dec = openvpn::decode_tcp_frame(std::span(h->tcp_rx_buf).subspan(h->tcp_rx_head));
                if (!dec) { h->stop(); co_return capy::results<>{}; }
                if (!*dec) break;
                auto pkt = std::move((*dec)->first);
                h->consume_tcp_rx((*dec)->second);
                h->handle_wire_data(pkt, now_ms());
                if (h->stopped) co_return capy::results<>{};
            }
            if (h->detour_tunnel) {
                auto r = co_await h->detour_tunnel->read(tmp);
                if (!r || *r == 0) break;
                h->tcp_rx_buf.insert(h->tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(*r));
            } else if (h->tcp && h->tcp->is_open()) {
                auto [ec, n] = co_await h->tcp->read_some(capy::mutable_buffer(tmp.data(), tmp.size()));
                if (ec || n == 0) break;
                h->tcp_rx_buf.insert(h->tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            } else break;
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::tcp_tx_loop(HostState* h) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested()) {
            h->tx_event.clear();
            if (h->tx_ring.empty()) { auto [ec] = co_await h->tx_event.wait(); if (ec) break; continue; }
            auto const idx = h->tx_ring.front();
            auto pkt = std::move(h->tx_slots[idx]);
            h->tx_ring.consume();
            bool ok = true;
            if (h->detour_tunnel) ok = co_await h->detour_tunnel->send(pkt);
            else if (h->tcp && h->tcp->is_open()) {
                for (std::span<std::uint8_t const> rest = pkt; !rest.empty(); ) {
                    auto [ec, n] = co_await h->tcp->write_some(capy::const_buffer(rest.data(), rest.size()));
                    if (ec || n == 0 || n > rest.size()) { ok = false; break; }
                    rest = rest.subspan(n);
                }
            } else ok = false;
            if (!ok) break;
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::timer_loop(HostState* h) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested()) {
            h->timer_wake.clear();
            if (h->stopped || h->stop_src.stop_requested()) break;
            auto const ms = now_ms();
            h->mux.tick(ms);
            h->data.expire_grace(ms);
            if (h->ctrl) {
                if (h->reneg.phase == RenegState::Phase::idle && h->ctrl->should_trigger_soft_reset(h->data, ms))
                    h->start_client_soft_reset(ms);
                if (h->reneg.phase != RenegState::Phase::idle) {
                    if (ms >= h->reneg.deadline_ms) h->abort_reneg();
                    else {
                        if (h->reneg.phase == RenegState::Phase::tls_handshake) h->pump_reneg(ms);
                        for (auto const& rp : h->ctrl->retransmit_due(ms, 350)) (void)h->enqueue_ctrl(rp);
                    }
                } else if (h->ctrl->has_unacked() && h->last_reneg_done_ms > 0 && ms < h->last_reneg_done_ms + 5000u) {
                    for (auto const& rp : h->ctrl->retransmit_due(ms, 350)) (void)h->enqueue_ctrl(rp);
                }
            }
            if (h->ping_s > 0 && ms >= h->last_tx_ms && ms - h->last_tx_ms >= static_cast<std::uint64_t>(h->ping_s) * 1000u) {
                if (auto ping = h->data.seal_data_v2(openvpn::ping_magic)) { h->last_tx_ms = ms; (void)h->enqueue_wire_packet(std::move(*ping)); }
            }
            if (h->ping_restart_s > 0 && h->last_rx_ms > 0 && ms >= h->last_rx_ms &&
                ms - h->last_rx_ms >= static_cast<std::uint64_t>(h->ping_restart_s) * 1000u) { h->stop(); break; }
            std::optional<std::uint64_t> next = h->mux.next_tick_ms(ms);
            auto clamp = [&](std::uint64_t t) noexcept { if (!next || t < *next) next = t; };
            if (h->ping_s > 0) clamp(h->last_tx_ms + static_cast<std::uint64_t>(h->ping_s) * 1000u);
            if (h->ping_restart_s > 0 && h->last_rx_ms > 0) clamp(h->last_rx_ms + static_cast<std::uint64_t>(h->ping_restart_s) * 1000u);
            auto const& pol = h->data.renegotiation_policy();
            if (pol.interval_ms > 0 && h->active_key_activated_ms > 0 && h->reneg.phase == RenegState::Phase::idle)
                clamp(h->active_key_activated_ms + pol.interval_ms);
            if (h->reneg.phase != RenegState::Phase::idle) { clamp(h->reneg.deadline_ms); clamp(ms + 350u); }
            else if (h->ctrl && h->ctrl->has_unacked() && h->last_reneg_done_ms > 0 && ms < h->last_reneg_done_ms + 5000u) clamp(ms + 350u);
            if (next) {
                auto const wait_ms = *next > ms ? (*next - ms) : 1u;
                (void)co_await io::timeout(h->timer_wake.wait(), Clock::now() + std::chrono::milliseconds(wait_ms));
            } else if (auto [ec] = co_await h->timer_wake.wait(); ec) break;
        }
        co_return capy::results<>{};
    }

    auto HostState::stop() noexcept -> void {
        if (stopped) return;
        if (!use_tcp && started && data.ready() && exit_notify_count > 0 && udp && udp->is_open()) {
            auto const occ = make_occ_exit_payload();
            auto const peer = to_socket_peer(udp_target);
            auto const handle = platform::to_socket_handle(udp->native_handle());
            unsigned const copies = std::min<unsigned>(exit_notify_count, 5u);
            for (unsigned i = 0; i < copies; ++i) {
                if (auto sealed = data.seal_data_v2(occ))
                    (void)platform::send_raw_datagram(handle, peer, std::as_bytes(std::span(*sealed)));
            }
        }
        stopped = true;
        stop_src.request_stop();
        ready_event.set();
        tx_event.set();
        timer_wake.set();
        mux.reset_flows();
        reneg.reset();
        if (dns_gen != 0) { endpoints::clear_vpn_dns_if_generation(dns_key, dns_gen); dns_gen = 0; }
        if (detour_tunnel) detour_tunnel->cancel();
        if (detour_session) detour_session->close();
        if (tcp) tcp->cancel();
        if (udp) udp->cancel();
    }
}
