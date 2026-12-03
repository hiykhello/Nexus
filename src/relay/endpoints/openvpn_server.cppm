// OpenVPN Server Endpoint Host interface (UDP & TCP, TLS 1.3 mTLS, tls-crypt-v2, live soft-reset).
module;
#include <boost/corosio/io_context.hpp>

export module relay.endpoints.openvpn_server;
import std;
import config.endpoint_types;
import openvpn.types;
import tls.mtls;
import corosio;

export namespace relay::endpoints {
    struct OpenVpnServerCallbacks {
        std::function<void(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet)> on_client_ip;
        std::function<void(std::uint32_t peer_id, std::string_view username, std::optional<std::string_view> cert_cn)> on_client_connected;
        std::function<void(std::uint32_t peer_id)> on_client_disconnected;
        bool issue_auth_token = true;
        bool start_paused = false;
    };

    struct OpenVpnServerStats {
        std::size_t active_clients = 0;
        std::uint64_t handshakes_completed = 0;
        std::uint64_t rekeys_completed = 0;
        std::uint64_t auth_token_rekeys = 0;
        std::uint64_t mtls_verified_clients = 0;
        std::uint64_t exit_notifies_received = 0;
        std::uint64_t data_rx_packets = 0;
        std::uint64_t data_tx_packets = 0;
        std::optional<openvpn::Cipher> last_negotiated_cipher;
        std::uint8_t last_active_key_id = 0;
    };

    class OpenVpnServerHost {
        struct Impl;
        std::shared_ptr<Impl> impl_;

        explicit OpenVpnServerHost(std::shared_ptr<Impl> impl) noexcept;

    public:
        ~OpenVpnServerHost();
        OpenVpnServerHost(OpenVpnServerHost const&) = delete;
        auto operator=(OpenVpnServerHost const&) -> OpenVpnServerHost& = delete;
        OpenVpnServerHost(OpenVpnServerHost&&) noexcept = default;
        auto operator=(OpenVpnServerHost&&) noexcept -> OpenVpnServerHost& = default;

        // Validate config, load TLS credentials / client CA / static or v2 keys / users, and build host.
        [[nodiscard]] static auto create(corosio::io_context& context,
                                         config::OpenVpnServerEndpoint cfg,
                                         OpenVpnServerCallbacks callbacks = {})
            -> std::expected<std::shared_ptr<OpenVpnServerHost>, std::string>;

        // Bind UDP or TCP listener and spawn event-driven Corosio server coroutines.
        // Returns the actual bound listening port (supports ephemeral port 0 in tests).
        [[nodiscard]] auto start() -> std::expected<std::uint16_t, std::string>;

        // Inject an IP packet addressed to a specific connected client peer_id.
        auto send_ip_to_peer(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool;

        // Route an IPv4/IPv6 packet by its destination IP to the owning leased client peer.
        auto send_ip_packet(std::span<std::uint8_t const> ip_packet) -> bool;

        // Trigger a server-initiated live CONTROL_SOFT_RESET_V1 rekey on an active client session.
        auto trigger_rekey(std::uint32_t peer_id) -> bool;

        // Cancel listeners and client sessions cleanly without blocking sleep.
        auto set_admitting(bool admitting) noexcept -> void;
        auto stop() noexcept -> void;

        [[nodiscard]] auto running() const noexcept -> bool;
        [[nodiscard]] auto quiesced() const noexcept -> bool;
        [[nodiscard]] auto bound_port() const noexcept -> std::uint16_t;
        [[nodiscard]] auto stats() const -> OpenVpnServerStats;
    };
}
