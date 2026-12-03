// OpenVPN server per-client protocol state machine declaration.
export module relay.endpoints.openvpn_server_session;
import std;
export import relay.endpoints.openvpn_server_pool;
import tls.mtls;
import tls.server_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;

export namespace relay::endpoints::ovpn_srv_detail {
    class ServerClientSession {
    public:
        enum class Phase : std::uint8_t {
            init, tls_handshake, wait_km2, wait_push_req, established,
            reneg_tls, reneg_wait_km2, reneg_staged, closed
        };

    private:
        ServerSharedConfig const& shared_;
        ClientLease lease_;
        openvpn::ControlChannel ctrl_;
        openvpn::DataChannel data_;
        openvpn::TlsAuthCodec tls_auth_;
        openvpn::TlsCryptCodec tls_crypt_;
        openvpn::TlsCryptV2ServerCodec tls_crypt_v2_;
        std::uint32_t epoch_s_ = 0;
        bool codec_ok_ = false;

        Phase phase_ = Phase::init;
        std::optional<tls::ServerHandshakeIo> hs_;
        std::optional<tls::ApplicationIo> app_;
        std::vector<std::uint8_t> tls_rx_;
        std::vector<std::uint8_t> app_plain_;
        openvpn::PushConfig effective_push_{};
        std::optional<tls::VerifiedPeerCertificate> peer_cert_;
        std::string authenticated_user_;
        std::string auth_token_secret_;
        std::string auth_token_user_plain_;
        std::uint8_t pending_reneg_kid_ = 0;
        bool pending_reneg_used_token_ = false;
        std::uint64_t reneg_staged_ms_ = 0;
        std::uint64_t active_key_activated_ms_ = 0;
        std::uint64_t last_rx_ms_ = 0;
        std::uint64_t last_tx_ms_ = 0;

        auto encode_ctrl(openvpn::ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string>;
        auto decode_ctrl(std::span<std::uint8_t const> wire) -> std::expected<openvpn::ControlPacket, std::string>;
        auto emit_ctrl(openvpn::ControlPacket const& pkt, SessionOutcome& out) -> bool;
        auto flush_app_tx(std::uint64_t ms, SessionOutcome& out) -> bool;
        auto start_tls_handshake(std::uint64_t ms) -> bool;
        auto build_server_hs_cfg(bool include_auth_token) -> openvpn::ServerHandshakeConfig;
        auto pump_tls(std::uint64_t ms, SessionOutcome& out) -> void;
        auto pump_app(std::uint64_t ms, SessionOutcome& out) -> void;
        auto promote_staged(std::uint64_t ms, SessionOutcome& out) -> void;

    public:
        ServerClientSession(ServerSharedConfig const& shared, ClientLease lease, std::uint64_t local_sid, std::uint64_t now_ms);
        ~ServerClientSession();
        ServerClientSession(ServerClientSession const&) = delete;
        auto operator=(ServerClientSession const&) -> ServerClientSession& = delete;

        [[nodiscard]] auto lease() const noexcept -> ClientLease const& { return lease_; }
        [[nodiscard]] auto peer_id() const noexcept -> std::uint32_t { return lease_.peer_id; }
        [[nodiscard]] auto established() const noexcept -> bool { return data_.ready(); }
        [[nodiscard]] auto closed() const noexcept -> bool { return phase_ == Phase::closed; }
        [[nodiscard]] auto active_cipher() const noexcept -> openvpn::Cipher { return data_.active_cipher(); }
        [[nodiscard]] auto active_key_id() const noexcept -> std::uint8_t { return data_.active_key_id(); }
        [[nodiscard]] auto username() const noexcept -> std::string_view { return authenticated_user_; }
        [[nodiscard]] auto peer_cert_cn() const noexcept -> std::optional<std::string_view> {
            return peer_cert_ ? std::optional<std::string_view>(peer_cert_->common_name) : std::nullopt;
        }
        [[nodiscard]] auto has_verified_peer_cert() const noexcept -> bool { return peer_cert_.has_value(); }

        auto on_wire_packet(std::span<std::uint8_t const> wire, std::uint64_t ms) -> SessionOutcome;
        auto initiate_soft_reset(std::uint64_t ms) -> SessionOutcome;
        auto seal_outgoing_ip(std::span<std::uint8_t const> ip_packet, std::uint64_t ms) -> std::optional<std::vector<std::uint8_t>>;
        auto tick(std::uint64_t ms) -> SessionOutcome;
        [[nodiscard]] auto next_deadline_ms(std::uint64_t ms) const noexcept -> std::optional<std::uint64_t>;
    };
}
