// Disabled CLI stub for EndpointKind::openvpn_server when openvpn feature is not enabled.
export module cli.openvpn_server;
export import cli.openvpn_server_detail;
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
        std::atomic<std::uint64_t> packets_dropped_invalid{0};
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
    public:
        OpenVpnServerRuntime() = default;
        ~OpenVpnServerRuntime() = default;
        OpenVpnServerRuntime(OpenVpnServerRuntime const&) = delete;
        auto operator=(OpenVpnServerRuntime const&) -> OpenVpnServerRuntime& = delete;
        OpenVpnServerRuntime(OpenVpnServerRuntime&&) noexcept = default;
        auto operator=(OpenVpnServerRuntime&&) noexcept -> OpenVpnServerRuntime& = default;

        [[nodiscard]] auto configure_endpoint(std::string_view, config::OpenVpnServerEndpoint const&,
            logging::Runtime const* = nullptr,
            std::shared_ptr<OpenVpnServerPacketHooks> = {}) -> std::expected<std::size_t, std::string> {
            return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
        }
        [[nodiscard]] auto configure_all(config::Config const& cfg, logging::Runtime const* = nullptr)
            -> std::expected<void, std::string> {
            if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                    return ep.kind == config::EndpointKind::openvpn_server;
                })) {
                return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
            }
            return {};
        }
        [[nodiscard]] auto start() -> std::expected<std::vector<std::uint16_t>, std::string> { return {}; }
        [[nodiscard]] auto validate_reload(config::Config const& cfg, bool = false) const
            -> std::expected<void, std::string> {
            if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                    return ep.kind == config::EndpointKind::openvpn_server;
                })) {
                return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
            }
            return {};
        }
        struct StagedReload {
            StagedReload() = default;
            ~StagedReload() = default;
            StagedReload(StagedReload&&) noexcept = default;
            auto operator=(StagedReload&&) noexcept -> StagedReload& = default;
            StagedReload(StagedReload const&) = delete;
            auto operator=(StagedReload const&) -> StagedReload& = delete;
        };
        [[nodiscard]] auto prepare_reload(config::Config const& cfg, logging::Runtime const* logs = nullptr,
            bool = false) -> std::expected<StagedReload, std::string> {
            if (auto ok = configure_all(cfg, logs); !ok) return std::unexpected(std::move(ok.error()));
            return StagedReload{};
        }
        auto commit_reload(StagedReload&&) noexcept -> void {}
        auto rollback_reload(StagedReload&&) noexcept -> void {}
        [[nodiscard]] auto reload(config::Config const& cfg, logging::Runtime const* logs = nullptr,
            bool = false) -> std::expected<void, std::string> {
            return configure_all(cfg, logs);
        }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return 0; }
        [[nodiscard]] auto bound_port(std::size_t) const noexcept -> std::uint16_t { return 0; }
        [[nodiscard]] auto endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
        [[nodiscard]] auto device_name(std::size_t) const -> std::string { return {}; }
        [[nodiscard]] auto stats(std::size_t) const -> OpenVpnServerRuntimeStats { return {}; }
        [[nodiscard]] auto inject_ip_packet(std::size_t, std::span<std::uint8_t const>) -> bool { return false; }
        [[nodiscard]] auto healthy() const noexcept -> bool { return true; }
        [[nodiscard]] auto failure() const -> std::optional<std::string> { return std::nullopt; }
        auto begin_drain() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool { return true; }
        auto stop() noexcept -> void {}
    };
}
