module openvpn.control;
import std;
import crypto;
import encoding.hex;
import openvpn.session;

namespace openvpn {
    auto ControlChannel::retire_acks(ControlPacket const& pkt) -> void {
        if (pkt.acks.empty() || !handshake_started_ || pkt.session_id != remote_sid_ ||
            pkt.remote_session_id != local_sid_) return;
        for (auto ack : pkt.acks) {
            std::erase_if(unacked_, [ack, kid = pkt.key_id](auto const& u) {
                return u.pkt.key_id == kid && u.pkt.packet_id == ack;
            });
        }
    }

    auto ControlChannel::reset_epoch(std::uint8_t new_key_id) -> void {
        key_id_ = new_key_id;
        next_tx_pid_ = 1;
        expected_rx_pid_ = 1;
        pending_acks_.clear();
        unacked_.clear();
        rx_reorder_.clear();
        rx_reorder_bytes_ = 0;
    }

    auto ControlChannel::begin_client_reset(std::uint64_t now_ms) -> ControlPacket {
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_client_v2,
            .key_id = 0,
            .session_id = local_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < 64) unacked_.push_back({pkt, now_ms});
        return pkt;
    }

    auto ControlChannel::begin_client_reset_v3(std::uint64_t now_ms) -> ControlPacket {
        client_used_v3_ = true;
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_client_v3,
            .key_id = 0,
            .session_id = local_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < 64) unacked_.push_back({pkt, now_ms});
        return pkt;
    }

    auto ControlChannel::make_server_reset(std::uint64_t now_ms) -> ControlPacket {
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_server_v2,
            .key_id = 0,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < 64) unacked_.push_back({pkt, now_ms});
        return pkt;
    }

    auto ControlChannel::begin_soft_reset(std::uint8_t new_key_id, std::uint64_t now_ms)
        -> std::expected<ControlPacket, std::string> {
        if (!handshake_started_ || remote_sid_ == 0)
            return std::unexpected("cannot soft-reset before OpenVPN handshake is established");
        if (new_key_id == 0 || new_key_id > 7)
            return std::unexpected("OpenVPN soft-reset key_id must be in 1..7");
        if (new_key_id == key_id_)
            return std::unexpected("OpenVPN soft-reset key_id must advance past current key_id");

        reset_epoch(new_key_id);
        soft_reset_in_progress_ = true;
        peer_soft_reset_key_id_.reset();
        ControlPacket pkt{
            .opcode = Opcode::control_soft_reset_v1,
            .key_id = new_key_id,
            .session_id = local_sid_,
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        unacked_.push_back({pkt, now_ms});
        return pkt;
    }

    auto ControlChannel::begin_next_soft_reset(std::uint64_t now_ms) -> std::expected<ControlPacket, std::string> {
        return begin_soft_reset(next_key_id(key_id_), now_ms);
    }

    auto ControlChannel::make_soft_reset_reply(std::uint64_t now_ms) -> std::expected<ControlPacket, std::string> {
        if (!handshake_started_ || remote_sid_ == 0 || !soft_reset_in_progress_ || key_id_ == 0)
            return std::unexpected("no active OpenVPN soft-reset to acknowledge");
        ControlPacket pkt{
            .opcode = Opcode::control_soft_reset_v1,
            .key_id = key_id_,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < 64) unacked_.push_back({pkt, now_ms});
        return pkt;
    }

    auto ControlChannel::complete_soft_reset() noexcept -> void {
        soft_reset_in_progress_ = false;
        peer_soft_reset_key_id_.reset();
    }

    auto ControlChannel::should_trigger_soft_reset(DataChannel const& dc, std::uint64_t now_ms) const noexcept -> bool {
        return handshake_started_ && !soft_reset_in_progress_ && dc.needs_renegotiation(now_ms);
    }

    auto ControlChannel::on_packet(ControlPacket const& pkt, std::uint64_t now_ms, bool allow_new_soft_reset)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        (void)now_ms;
        if (pkt.session_id == 0) return std::unexpected("invalid zero OpenVPN session_id");
        auto record_ack = [&](std::uint32_t pid) {
            if (std::ranges::contains(pending_acks_, pid)) return;
            if (pending_acks_.size() >= 255) pending_acks_.erase(pending_acks_.begin());
            pending_acks_.push_back(pid);
        };
        if (pkt.opcode == Opcode::ack_v1) {
            retire_acks(pkt);
            return std::vector<std::uint8_t>{};
        }

        if (!server_role_ && pkt.opcode == Opcode::control_hard_reset_server_v2) {
            if (!handshake_started_) {
                remote_sid_ = pkt.session_id;
                handshake_started_ = true;
            } else if (pkt.session_id != remote_sid_) {
                return std::unexpected("OpenVPN server session_id mismatch");
            }
            retire_acks(pkt);
            if (pkt.key_id == key_id_ && pkt.packet_id) record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (server_role_ && (pkt.opcode == Opcode::control_hard_reset_client_v2 ||
                             pkt.opcode == Opcode::control_hard_reset_client_v3)) {
            if (!handshake_started_) {
                remote_sid_ = pkt.session_id;
                handshake_started_ = true;
                client_used_v3_ = (pkt.opcode == Opcode::control_hard_reset_client_v3);
            } else if (pkt.session_id != remote_sid_) {
                return std::unexpected("OpenVPN client session_id mismatch");
            }
            retire_acks(pkt);
            if (pkt.key_id == key_id_ && pkt.packet_id) record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (pkt.opcode == Opcode::control_soft_reset_v1) {
            if (!handshake_started_ || pkt.session_id != remote_sid_ || !pkt.packet_id)
                return std::unexpected("unexpected OpenVPN P_CONTROL_SOFT_RESET_V1 packet");
            if (!pkt.acks.empty() && pkt.remote_session_id != local_sid_)
                return std::unexpected("OpenVPN soft-reset remote_session_id mismatch");
            if (pkt.key_id == 0 || pkt.key_id > 7)
                return std::unexpected("invalid OpenVPN soft-reset key_id");
            if (pkt.key_id != key_id_) {
                if (!allow_new_soft_reset || soft_reset_in_progress_)
                    return std::unexpected("OpenVPN soft-reset rejected in current phase");
                if (key_id_ != 0) {
                    std::uint8_t const fwd = (pkt.key_id >= key_id_)
                        ? static_cast<std::uint8_t>(pkt.key_id - key_id_)
                        : static_cast<std::uint8_t>(7u - key_id_ + pkt.key_id);
                    if (fwd > 3u) return std::vector<std::uint8_t>{}; // ignore stale retired key_id
                }
                reset_epoch(pkt.key_id);
                soft_reset_in_progress_ = true;
                peer_soft_reset_key_id_ = pkt.key_id;
            } else {
                retire_acks(pkt);
            }
            record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (pkt.opcode == Opcode::control_v1 || pkt.opcode == Opcode::control_wkc_v1) {
            if (!handshake_started_ || pkt.session_id != remote_sid_ || !pkt.packet_id)
                return std::unexpected("unexpected OpenVPN P_CONTROL_V1 packet");
            if (pkt.key_id != key_id_) {
                // Ignore stale control packets belonging to a previous key epoch.
                return std::vector<std::uint8_t>{};
            }
            retire_acks(pkt);
            if (pkt.payload.size() > kMaxReorderBytes)
                return std::unexpected("OpenVPN control payload exceeds byte cap");
            std::uint32_t pid = *pkt.packet_id;
            std::vector<std::uint8_t> delivered;
            if (pid == expected_rx_pid_) {
                delivered.assign(pkt.payload.begin(), pkt.payload.end());
                ++expected_rx_pid_;
            } else if (pid > expected_rx_pid_) {
                if (!rx_reorder_.contains(pid)) {
                    if (rx_reorder_.size() >= 32)
                        return std::unexpected("OpenVPN control reorder buffer full");
                    if (pkt.payload.size() > kMaxReorderBytes - rx_reorder_bytes_)
                        return std::unexpected("OpenVPN control reorder buffer byte cap exceeded");
                    rx_reorder_bytes_ += pkt.payload.size();
                    rx_reorder_.emplace(pid, pkt.payload);
                }
            }
            record_ack(pid);
            for (auto it = rx_reorder_.find(expected_rx_pid_); it != rx_reorder_.end();
                 it = rx_reorder_.find(expected_rx_pid_)) {
                rx_reorder_bytes_ -= it->second.size();
                delivered.insert(delivered.end(), it->second.begin(), it->second.end());
                rx_reorder_.erase(it);
                ++expected_rx_pid_;
            }
            return delivered;
        }
        return std::vector<std::uint8_t>{};
    }

    auto ControlChannel::enqueue_tls_bytes(std::span<std::uint8_t const> data, std::uint64_t now_ms)
        -> std::vector<ControlPacket> {
        std::vector<ControlPacket> out;
        if (data.empty() || data.size() > 64u * 1000u) return out;
        std::size_t const chunks = (data.size() + 999u) / 1000u;
        if (unacked_.size() > 64u - chunks) return out;
        std::size_t off = 0;
        while (off < data.size()) {
            std::size_t chunk = std::min<std::size_t>(data.size() - off, 1000);
            ControlPacket pkt{
                .opcode = Opcode::control_v1,
                .key_id = key_id_,
                .session_id = local_sid_,
                .acks = std::exchange(pending_acks_, {}),
                .remote_session_id = remote_sid_,
                .packet_id = next_tx_pid_++,
                .payload = std::vector<std::uint8_t>(data.begin() + static_cast<std::ptrdiff_t>(off),
                                                     data.begin() + static_cast<std::ptrdiff_t>(off + chunk)),
            };
            unacked_.push_back({pkt, now_ms});
            out.push_back(std::move(pkt));
            off += chunk;
        }
        return out;
    }

    auto ControlChannel::take_ack() -> std::optional<ControlPacket> {
        if (pending_acks_.empty() || remote_sid_ == 0) return std::nullopt;
        return ControlPacket{
            .opcode = Opcode::ack_v1,
            .key_id = key_id_,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
        };
    }

    auto ControlChannel::retransmit_due(std::uint64_t now_ms, std::uint64_t rto_ms) -> std::vector<ControlPacket> {
        std::vector<ControlPacket> out;
        for (auto& u : unacked_) {
            if (now_ms >= u.last_sent_ms && now_ms - u.last_sent_ms >= rto_ms) {
                if (!pending_acks_.empty() && remote_sid_ != 0 && u.pkt.key_id == key_id_) {
                    u.pkt.acks = std::exchange(pending_acks_, {});
                    u.pkt.remote_session_id = remote_sid_;
                }
                u.last_sent_ms = now_ms;
                out.push_back(u.pkt);
            }
        }
        return out;
    }

    auto ControlChannel::server_process_key_method2(std::span<std::uint8_t const> client_km_wire,
                                                    ServerHandshakeConfig const& cfg) const
        -> std::expected<ServerHandshakeResult, std::string> {
        if (!server_role_) return std::unexpected("server_process_key_method2 requires server role");
        if (!handshake_started_ || remote_sid_ == 0)
            return std::unexpected("OpenVPN server session not initialized");
        if ((cfg.peer_id & 0xff000000u) != 0)
            return std::unexpected("invalid 24-bit OpenVPN peer_id");

        auto cli = decode_key_method2_client(client_km_wire);
        if (!cli) return std::unexpected(cli.error());

        auto negotiated = negotiate_cipher(cfg.data_ciphers, cli->peer_info, cli->options);
        if (!negotiated) return std::unexpected(negotiated.error());

        KeyMethod2Server srv;
        if (!crypto::random_bytes(srv.random1) || !crypto::random_bytes(srv.random2))
            return std::unexpected("failed to generate OpenVPN server key-method2 randomness");
        srv.options = build_options_string(cfg.transport, *negotiated, cfg.tun_mtu, true, cfg.tls_auth_enabled);
        srv.peer_info = build_server_peer_info(cfg.data_ciphers);

        auto srv_wire = encode_key_method2_server(srv);
        if (!srv_wire) return std::unexpected(srv_wire.error());

        auto keys = derive_key_method2_keys(
            cli->pre_master, cli->random1, srv.random1, cli->random2, srv.random2,
            remote_sid_, local_sid_, true);
        if (!keys) return std::unexpected(keys.error());

        PushConfig push = cfg.push_config;
        push.cipher = *negotiated;
        push.peer_id = cfg.peer_id;

        ServerHandshakeResult res;
        res.negotiated_cipher = *negotiated;
        res.client_km = std::move(*cli);
        res.server_km = std::move(srv);
        res.server_km_wire = std::move(*srv_wire);
        res.keys = std::move(*keys);
        res.effective_push = std::move(push);
        return res;
    }

    auto ControlChannel::server_handle_control_message(std::string_view msg, PushConfig const& push_cfg) const
        -> std::expected<std::optional<std::vector<std::uint8_t>>, std::string> {
        if (!server_role_) return std::unexpected("server_handle_control_message requires server role");
        switch (classify_control_message(msg)) {
        case ControlMessageKind::push_request:
            return encode_control_message(encode_push_reply(push_cfg));
        case ControlMessageKind::exit_notify:
            return std::nullopt;
        default:
            return std::unexpected("unsupported client control message");
        }
    }

    auto parse_static_key_v1(std::string_view pem) -> std::expected<std::array<std::uint8_t, 256>, std::string> {
        constexpr std::string_view begin_mark = "-----BEGIN OpenVPN Static key V1-----";
        constexpr std::string_view end_mark = "-----END OpenVPN Static key V1-----";
        auto bpos = pem.find(begin_mark);
        if (bpos == std::string_view::npos) return std::unexpected("missing OpenVPN Static key V1 begin marker");
        bpos += begin_mark.size();
        auto epos = pem.find(end_mark, bpos);
        if (epos == std::string_view::npos) return std::unexpected("missing OpenVPN Static key V1 end marker");
        std::string hex;
        struct HexWipe {
            std::string& s;
            ~HexWipe() { if (!s.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size())); }
        } hex_wipe{hex};
        hex.reserve(512);
        for (char c : pem.substr(bpos, epos - bpos)) {
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) hex.push_back(c);
            else return std::unexpected("invalid hex character in OpenVPN Static key V1");
        }
        if (hex.size() != 512) return std::unexpected("OpenVPN Static key V1 must be 512 hex chars");
        std::array<std::uint8_t, 256> out{};
        if (!encoding::hex_decode(hex, out))
            return std::unexpected("invalid hex character in OpenVPN Static key V1");
        return out;
    }
}
