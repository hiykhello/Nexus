// Runtime specification and validation for system-TUN WireGuard endpoints.
export module relay.endpoints.wireguard_spec;
import std;
import config;
import relay.endpoints.host_dns_types;
import net.udp_socket;
import wireguard.routing;
import wireguard;
import packet.tun_network_types;
import platform.socket_options;

export namespace endpoint {
    enum class AddressStrategy { prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    struct Server {
        std::string host;
        std::uint16_t port = 0;
        std::optional<net::UdpEndpoint> numeric;
    };
    struct Peer {
        std::string name, public_key_file;
        std::optional<std::string> preshared_key_file;
        std::optional<Server> server;
        bool local_bootstrap = false;
        std::optional<AddressStrategy> strategy;
        std::vector<wireguard::routing::Prefix> allowed_ips;
        std::uint16_t persistent_keepalive_seconds = 0;
    };
    struct Wireguard {
        std::string name, private_key_file, device;
        net::UdpEndpoint listen;
        packet::TunNetworkOptions network;
        platform::SocketBinding binding;
        std::uint32_t startup_timeout_ms = 10000;
        std::size_t queue_packets = 64, queue_bytes = 1024 * 1024;
        bool require_cookie = false, default_route = false, auto_cookie = false;
        wireguard::Provider provider_profile = wireguard::Provider::standard;
        std::array<std::uint8_t, 3> reserved{};
        HostDnsOptions host_dns;
        std::vector<Peer> peers;
    };
    [[nodiscard]] auto outer_allowed(Wireguard const&, net::UdpEndpoint const&) noexcept -> bool;
    [[nodiscard]] auto validate_spec(Wireguard const&) -> std::expected<void, std::string>;
    [[nodiscard]] auto from_config(config::WireGuardEndpoint const&, std::string_view name = {}) -> std::expected<Wireguard, std::string>;
}
