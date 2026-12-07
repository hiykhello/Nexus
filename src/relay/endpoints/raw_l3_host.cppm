// Raw L3 System TUN callback & session partition exported by relay.
module;
#include <proxy/proxy_macros.h>

export module relay:raw_l3_host;
import std;
import config;
import functional;
import proxy.v4;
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

    PRO_DEF_MEM_DISPATCH(RawL3Start, start);
    PRO_DEF_MEM_DISPATCH(RawL3SendIp, send_ip);
    PRO_DEF_MEM_DISPATCH(RawL3Stop, stop);
    PRO_DEF_MEM_DISPATCH(RawL3Drained, drained);
    PRO_DEF_MEM_DISPATCH(RawL3Healthy, healthy);
    PRO_DEF_MEM_DISPATCH(RawL3Failure, failure);
    struct RawL3SessionFacade : pro::facade_builder
        ::add_convention<RawL3Start, std::expected<void, std::string>(std::shared_ptr<relay::Server>, std::optional<std::size_t>)>
        ::add_convention<RawL3SendIp, bool(std::span<std::uint8_t const>)>
        ::add_convention<RawL3Stop, void() noexcept>
        ::add_convention<RawL3Drained, bool() const noexcept>
        ::add_convention<RawL3Healthy, bool() const noexcept>
        ::add_convention<RawL3Failure, std::optional<std::string>() const>
        ::build {};
    using RawL3Session = pro::proxy<RawL3SessionFacade>;

    [[nodiscard]] auto make_wireguard_raw_l3(config::WireGuardEndpoint const& cfg, RawL3Callbacks callbacks)
        -> std::expected<RawL3Session, std::string>;
    [[nodiscard]] auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const& cfg,
                                           std::uint64_t config_generation, RawL3Callbacks callbacks)
        -> std::expected<RawL3Session, std::string>;
    [[nodiscard]] auto make_openconnect_raw_l3(config::OpenConnectEndpoint const& cfg,
                                               std::uint64_t config_generation, RawL3Callbacks callbacks)
        -> std::expected<RawL3Session, std::string>;
}
