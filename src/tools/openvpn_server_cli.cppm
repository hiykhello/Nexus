// Feature-selected CLI runtime host for top-level EndpointKind::openvpn_server endpoints.
export module cli.openvpn_server;
import std;
import config;
import functional;
import logging.cli;

export namespace cli {
    struct OpenVpnServerPacketHooks {
        using ReplyFn = functional::function_ref<bool(std::span<std::uint8_t const>)>;
        using PacketFn = functional::move_only_function<bool(std::uint32_t peer_id,
            std::span<std::uint8_t const> ip_packet, ReplyFn reply)>;
        std::mutex mu;
        PacketFn on_packet;
        std::atomic<std::uint64_t> packets_in{0};
        std::atomic<std::uint64_t> packets_peer_routed{0};
        std::atomic<std::uint64_t> packets_icmp_replied{0};
        std::atomic<std::uint64_t> packets_out{0};
        std::atomic<std::uint64_t> clients_connected{0};
        std::atomic<std::uint64_t> clients_disconnected{0};
    };

    struct OpenVpnServerRuntimeStats {
        std::size_t active_clients = 0;
        std::uint64_t handshakes_completed = 0;
        std::uint64_t rekeys_completed = 0;
        std::uint64_t mtls_verified_clients = 0;
        std::uint64_t exit_notifies_received = 0;
        std::uint64_t data_rx_packets = 0;
        std::uint64_t data_tx_packets = 0;
    };

    class OpenVpnServerRuntime {
        struct Impl;
        std::unique_ptr<Impl> impl_;
    public:
        OpenVpnServerRuntime();
        ~OpenVpnServerRuntime();
        OpenVpnServerRuntime(OpenVpnServerRuntime const&) = delete;
        auto operator=(OpenVpnServerRuntime const&) -> OpenVpnServerRuntime& = delete;
        OpenVpnServerRuntime(OpenVpnServerRuntime&&) noexcept;
        auto operator=(OpenVpnServerRuntime&&) noexcept -> OpenVpnServerRuntime&;

        [[nodiscard]] auto configure_endpoint(std::string_view name, config::OpenVpnServerEndpoint const& ep,
            logging::Runtime const* logs = nullptr,
            std::shared_ptr<OpenVpnServerPacketHooks> hooks = {}) -> std::expected<std::size_t, std::string>;
        [[nodiscard]] auto configure_all(config::Config const& cfg, logging::Runtime const* logs = nullptr)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto start() -> std::expected<std::vector<std::uint16_t>, std::string>;
        [[nodiscard]] auto reload(config::Config const& cfg, logging::Runtime const* logs = nullptr,
            bool force_restart = false) -> std::expected<void, std::string>;
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t;
        [[nodiscard]] auto bound_port(std::size_t index) const noexcept -> std::uint16_t;
        [[nodiscard]] auto stats(std::size_t index) const -> OpenVpnServerRuntimeStats;
        [[nodiscard]] auto inject_ip_packet(std::size_t index, std::span<std::uint8_t const> ip_packet) -> bool;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto begin_drain() noexcept -> void;
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto stop() noexcept -> void;
    };
}
