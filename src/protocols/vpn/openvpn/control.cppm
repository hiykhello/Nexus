export module openvpn.control;
import std;
export import openvpn.wire;
import openvpn.session;

export namespace openvpn {
    struct ServerHandshakeConfig {
        std::vector<Cipher> data_ciphers;
        std::uint16_t tun_mtu = 1400;
        Transport transport = Transport::udp;
        bool tls_auth_enabled = false;
        std::uint32_t peer_id = 0;
        PushConfig push_config{};
    };

    struct ServerHandshakeResult {
        Cipher negotiated_cipher = Cipher::aes_256_gcm;
        KeyMethod2Client client_km{};
        KeyMethod2Server server_km{};
        std::vector<std::uint8_t> server_km_wire;
        KeyMaterial keys{};
        PushConfig effective_push{};
    };

    class ControlChannel {
        struct Unacked {
            ControlPacket pkt;
            std::uint64_t last_sent_ms = 0;
        };

        std::uint64_t local_sid_;
        std::uint64_t remote_sid_ = 0;
        bool server_role_;
        bool handshake_started_ = false;
        bool client_used_v3_ = false;
        std::uint8_t key_id_ = 0;
        bool soft_reset_in_progress_ = false;
        std::optional<std::uint8_t> peer_soft_reset_key_id_;
        std::uint32_t next_tx_pid_ = 1;
        std::uint32_t expected_rx_pid_ = 1;
        std::vector<std::uint32_t> pending_acks_;
        static constexpr std::size_t kMaxReorderBytes = 65536u;
        std::deque<Unacked> unacked_;
        std::map<std::uint32_t, std::vector<std::uint8_t>> rx_reorder_;
        std::size_t rx_reorder_bytes_ = 0;

        auto retire_acks(ControlPacket const& pkt) -> void;
        auto reset_epoch(std::uint8_t new_key_id) -> void;
    public:
        explicit ControlChannel(std::uint64_t local_sid, bool server_role = false) noexcept
            : local_sid_(local_sid), server_role_(server_role) {}

        [[nodiscard]] auto begin_client_reset(std::uint64_t now_ms) -> ControlPacket;
        [[nodiscard]] auto begin_client_reset_v3(std::uint64_t now_ms) -> ControlPacket;
        [[nodiscard]] auto make_server_reset(std::uint64_t now_ms) -> ControlPacket;

        // Live key renegotiation (CONTROL_SOFT_RESET_V1) for both client & server.
        [[nodiscard]] auto begin_soft_reset(std::uint8_t new_key_id, std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        [[nodiscard]] auto begin_next_soft_reset(std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        [[nodiscard]] auto make_soft_reset_reply(std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        auto complete_soft_reset() noexcept -> void;
        [[nodiscard]] auto should_trigger_soft_reset(DataChannel const& dc, std::uint64_t now_ms) const noexcept -> bool;

        [[nodiscard]] auto on_packet(ControlPacket const& pkt, std::uint64_t now_ms,
                                     bool allow_new_soft_reset = true)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto available_tx_bytes() const noexcept -> std::size_t {
            return unacked_.size() < 64u ? (64u - unacked_.size()) * 1000u : 0u;
        }
        [[nodiscard]] auto enqueue_tls_bytes(std::span<std::uint8_t const> data, std::uint64_t now_ms)
            -> std::vector<ControlPacket>;
        [[nodiscard]] auto take_ack() -> std::optional<ControlPacket>;
        [[nodiscard]] auto retransmit_due(std::uint64_t now_ms, std::uint64_t rto_ms = 500)
            -> std::vector<ControlPacket>;

        // Server-side KeyMethod2 & PUSH_REQUEST -> PUSH_REPLY helpers (ready for openvpn-server).
        [[nodiscard]] auto server_process_key_method2(std::span<std::uint8_t const> client_km_wire,
                                                      ServerHandshakeConfig const& cfg) const
            -> std::expected<ServerHandshakeResult, std::string>;
        [[nodiscard]] auto server_handle_control_message(std::string_view msg, PushConfig const& push_cfg) const
            -> std::expected<std::optional<std::vector<std::uint8_t>>, std::string>;

        [[nodiscard]] auto local_session_id() const noexcept -> std::uint64_t { return local_sid_; }
        [[nodiscard]] auto remote_session_id() const noexcept -> std::uint64_t { return remote_sid_; }
        [[nodiscard]] auto server_role() const noexcept -> bool { return server_role_; }
        [[nodiscard]] auto handshake_started() const noexcept -> bool { return handshake_started_; }
        [[nodiscard]] auto client_used_v3_reset() const noexcept -> bool { return client_used_v3_; }
        [[nodiscard]] auto key_id() const noexcept -> std::uint8_t { return key_id_; }
        [[nodiscard]] auto soft_reset_in_progress() const noexcept -> bool { return soft_reset_in_progress_; }
        [[nodiscard]] auto consume_peer_soft_reset() noexcept -> std::optional<std::uint8_t> {
            return std::exchange(peer_soft_reset_key_id_, std::nullopt);
        }
        [[nodiscard]] auto has_unacked() const noexcept -> bool { return !unacked_.empty(); }
    };

    [[nodiscard]] auto parse_static_key_v1(std::string_view pem)
        -> std::expected<std::array<std::uint8_t, 256>, std::string>;
}
