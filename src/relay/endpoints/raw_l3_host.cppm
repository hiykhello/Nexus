// Raw L3 System TUN callback & session partition exported by relay.
export module relay:raw_l3_host;
import std;
import config;
import functional;
import :server_interface;

export namespace relay::endpoints {
    struct RawIpNetworkSpec {
        std::string interface_name;
        std::uint16_t mtu = 1400;
        std::vector<std::string> addresses;
        std::vector<std::string> include_routes;
        std::vector<std::string> exclude_routes;
        bool auto_route = false;
        auto operator==(RawIpNetworkSpec const&) const -> bool = default;
    };

    struct RawL3Callbacks {
        functional::copyable_function<void(std::span<std::uint8_t const>)> on_rx_ip;
        functional::copyable_function<void(RawIpNetworkSpec const&)> on_network_update;
        functional::copyable_function<void(bool healthy, std::string_view detail)> on_health;
    };

    struct RawL3Session {
        virtual ~RawL3Session() = default;
        virtual auto start(std::shared_ptr<relay::Server> endpoint_server,
                           std::optional<std::size_t> detour_index)
            -> std::expected<void, std::string> = 0;
        virtual auto send_ip(std::span<std::uint8_t const> pkt) -> bool = 0;
        virtual auto stop() noexcept -> void = 0;
        [[nodiscard]] virtual auto drained() const noexcept -> bool = 0;
        [[nodiscard]] virtual auto healthy() const noexcept -> bool = 0;
        [[nodiscard]] virtual auto failure() const -> std::optional<std::string> = 0;
    };

    [[nodiscard]] auto make_wireguard_raw_l3(config::WireGuardEndpoint const& cfg, RawL3Callbacks callbacks)
        -> std::expected<std::unique_ptr<RawL3Session>, std::string>;
    [[nodiscard]] auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const& cfg,
                                           std::uint64_t config_generation, RawL3Callbacks callbacks)
        -> std::expected<std::unique_ptr<RawL3Session>, std::string>;
    [[nodiscard]] auto make_openconnect_raw_l3(config::OpenConnectEndpoint const& cfg,
                                               std::uint64_t config_generation, RawL3Callbacks callbacks)
        -> std::expected<std::unique_ptr<RawL3Session>, std::string>;
}
