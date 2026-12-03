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
    struct ServerEndpointKeyHash {
        using is_avalanching = void;
        [[nodiscard]] auto operator()(ServerEndpointKey const& k) const noexcept -> std::size_t {
            std::uint64_t a = 0, b = 0;
            std::memcpy(&a, k.addr.data(), 8);
            std::memcpy(&b, k.addr.data() + 8, 8);
            std::uint64_t h = ((static_cast<std::uint64_t>(k.v6 ? 1u : 0u) << 16) | k.port) ^ a;
            h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ull ^ b;
            h = (h ^ (h >> 27)) * 0x94d049bb133111ebull;
            return static_cast<std::size_t>(h ^ (h >> 31));
        }
    };

    struct DataRxResult {
        std::span<std::uint8_t const> rx_ip;
        bool authenticated_rx = false;
        bool rekey_promoted = false;
        bool rekey_used_auth_token = false;
        bool received_exit_notify = false;
        bool closed = false;
    };

    class ServerClientSession {
    public:
        static constexpr std::size_t kMaxTlsRxBytes = 65536u;
        static constexpr std::uint64_t kPendingHandshakeTimeoutMs = 8000u;
        static constexpr std::uint64_t kRekeyTimeoutMs = 15000u;

        enum class Phase : std::uint8_t {
            init, tls_handshake, wait_km2, wait_push_req, established,
            reneg_tls, reneg_wait_km2, reneg_staged, closed
        };

    private:
        ServerSharedConfig const& shared_;
        IpLeasePool& pool_;
        std::optional<ClientLease> lease_;
        openvpn::ControlChannel ctrl_;
        openvpn::DataChannel data_;
        openvpn::TlsAuthCodec tls_auth_;
        openvpn::TlsCryptCodec tls_crypt_;
        openvpn::TlsCryptV2ServerCodec tls_crypt_v2_;
        std::uint32_t epoch_s_ = 0;
        bool codec_ok_ = false;

        Phase phase_ = Phase::init;
        bool established_ = false;
        std::optional<tls::ServerHandshakeIo> hs_;
        std::optional<tls::ApplicationIo> app_;
        std::vector<std::uint8_t> tls_rx_;
        std::vector<std::uint8_t> app_plain_;
        openvpn::Cipher pending_init_cipher_ = openvpn::Cipher::aes_256_gcm;
        std::optional<openvpn::KeyMaterial> pending_init_keys_;
        openvpn::PushConfig effective_push_{};
        std::optional<tls::VerifiedPeerCertificate> peer_cert_;
        std::string authenticated_user_;
        std::string auth_token_secret_;
        std::string auth_token_user_plain_;

        std::uint8_t pending_reneg_kid_ = 0;
        bool pending_reneg_used_token_ = false;
        std::uint64_t created_ms_ = 0;
        std::uint64_t reneg_deadline_ms_ = 0;
        std::uint64_t reneg_staged_ms_ = 0;
        std::uint64_t active_key_activated_ms_ = 0;
        std::uint64_t last_rx_ms_ = 0;
        std::uint64_t last_tx_ms_ = 0;

        auto encode_ctrl(openvpn::ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string>;
        auto decode_ctrl(std::span<std::uint8_t const> wire) -> std::expected<openvpn::ControlPacket, std::string>;
        auto emit_ctrl(openvpn::ControlPacket const& pkt, SessionOutcome& out) -> bool;
        auto flush_app_tx(std::uint64_t ms, SessionOutcome& out) -> bool;
        auto start_tls_handshake(std::uint64_t ms, std::uint64_t deadline_ms) -> bool;
        auto clear_pending_init_keys() noexcept -> void;
        auto close_session(SessionOutcome& out) noexcept -> void;
        auto build_server_hs_cfg(bool include_auth_token) -> openvpn::ServerHandshakeConfig;
        auto pump_tls(std::uint64_t ms, SessionOutcome& out) -> void;
        auto pump_app(std::uint64_t ms, SessionOutcome& out) -> void;
        auto promote_staged(std::uint64_t ms, SessionOutcome& out) -> void;
        auto abort_rekey() noexcept -> void;

    public:
        ServerClientSession(ServerSharedConfig const& shared, IpLeasePool& pool, std::uint64_t local_sid, std::uint64_t now_ms);
        ~ServerClientSession();
        ServerClientSession(ServerClientSession const&) = delete;
        auto operator=(ServerClientSession const&) -> ServerClientSession& = delete;

        [[nodiscard]] auto has_lease() const noexcept -> bool { return lease_.has_value(); }
        [[nodiscard]] auto lease() const noexcept -> std::optional<ClientLease> const& { return lease_; }
        [[nodiscard]] auto take_lease() noexcept -> std::optional<ClientLease> { return std::exchange(lease_, std::nullopt); }
        [[nodiscard]] auto peer_id() const noexcept -> std::uint32_t { return lease_ ? lease_->peer_id : 0u; }
        [[nodiscard]] auto handshake_started() const noexcept -> bool { return ctrl_.handshake_started(); }
        [[nodiscard]] auto phase() const noexcept -> Phase { return phase_; }
        [[nodiscard]] auto created_ms() const noexcept -> std::uint64_t { return created_ms_; }
        [[nodiscard]] auto tls_rx_size() const noexcept -> std::size_t { return tls_rx_.size(); }
        [[nodiscard]] auto established() const noexcept -> bool { return established_ && data_.ready() && phase_ != Phase::closed; }
        [[nodiscard]] auto closed() const noexcept -> bool { return phase_ == Phase::closed; }
        [[nodiscard]] auto has_pending_tls_tx() const noexcept -> bool {
            return (hs_ && !hs_->pending_output().empty()) || (app_ && !app_->pending_output().empty());
        }
        [[nodiscard]] auto active_cipher() const noexcept -> openvpn::Cipher { return data_.active_cipher(); }
        [[nodiscard]] auto active_key_id() const noexcept -> std::uint8_t { return data_.active_key_id(); }
        [[nodiscard]] auto username() const noexcept -> std::string_view { return authenticated_user_; }
        [[nodiscard]] auto peer_cert_cn() const noexcept -> std::optional<std::string_view> {
            return peer_cert_ ? std::optional<std::string_view>(peer_cert_->common_name) : std::nullopt;
        }
        [[nodiscard]] auto has_verified_peer_cert() const noexcept -> bool { return peer_cert_.has_value(); }

        auto on_wire_packet(std::span<std::uint8_t const> wire, std::uint64_t ms) -> SessionOutcome;
        auto on_data_v2_to(std::span<std::uint8_t const> wire, std::span<std::uint8_t> plain_buf, std::uint64_t ms) -> DataRxResult;
        template<class Fn>
        auto on_data_v2_dispatch(std::span<std::uint8_t const> wire, std::uint64_t ms, Fn&& fn) -> void {
            if (wire.size() < openvpn::kDataV2Overhead) return;
            std::array<std::uint8_t, 4096> stack_plain{};
            std::vector<std::uint8_t> heap_plain;
            std::size_t const cap = wire.size() - openvpn::kDataV2Overhead;
            std::span<std::uint8_t> pbuf = cap <= stack_plain.size()
                ? std::span(stack_plain).first(cap) : (heap_plain.resize(cap), std::span(heap_plain));
            fn(on_data_v2_to(wire, pbuf, ms));
        }
        auto initiate_soft_reset(std::uint64_t ms) -> SessionOutcome;
        auto seal_outgoing_ip_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> ip_packet, std::uint64_t ms) -> std::optional<std::size_t>;
        auto seal_outgoing_ip(std::span<std::uint8_t const> ip_packet, std::uint64_t ms) -> std::optional<std::vector<std::uint8_t>>;
        auto seal_tcp_framed_ip(std::span<std::uint8_t const> ip_packet, std::uint64_t ms) -> std::optional<std::vector<std::uint8_t>> {
            if (ip_packet.size() > 65535u - openvpn::kDataV2Overhead) return std::nullopt;
            std::vector<std::uint8_t> framed(2u + ip_packet.size() + openvpn::kDataV2Overhead);
            auto n = seal_outgoing_ip_to(std::span(framed).subspan(2), ip_packet, ms);
            if (!n || *n > 65535u) return std::nullopt;
            framed[0] = static_cast<std::uint8_t>((*n >> 8) & 0xffu);
            framed[1] = static_cast<std::uint8_t>(*n & 0xffu);
            framed.resize(2u + *n);
            return framed;
        }
        auto tick(std::uint64_t ms) -> SessionOutcome;
        [[nodiscard]] auto next_deadline_ms(std::uint64_t ms) const noexcept -> std::optional<std::uint64_t>;
    };
}
