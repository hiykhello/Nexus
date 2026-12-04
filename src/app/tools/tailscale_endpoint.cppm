export module cli.tailscale_endpoint;
import std;
import capy;
import corosio;
import functional;
import net.udp_socket;
import relay;

export namespace cli::tailscale_endpoint {
    struct BootstrapDnsServer {
        std::array<std::uint8_t, 16> address{};
        bool ipv6 = false;
        std::uint16_t port = 53;
        bool tcp = false;
        auto operator==(BootstrapDnsServer const&) const -> bool = default;
    };

    using BootstrapLookupFn = functional::copyable_function<
        capy::task<std::expected<std::vector<corosio::endpoint>, int>>(
            corosio::io_context&, std::string_view host, std::uint16_t port, std::chrono::steady_clock::time_point deadline)>;

    struct RelayConfig {
        std::string authority, server_name, ca_file;
        std::string host;
        std::uint16_t port = 443;
        std::optional<net::UdpEndpoint> server;
        std::optional<std::array<std::uint8_t, 32>> pin;
        std::uint16_t region = 0;
    };

    struct Config {
        std::string tag;
        std::string name, interface, authority, server_name, ca_file, auth_key_file, state_dir;
        std::string control_url = "https://controlplane.tailscale.com";
        std::string control_host;
        std::uint16_t control_port = 443;
        std::optional<net::UdpEndpoint> control;
        net::UdpEndpoint listen{4, {0, 0, 0, 0}, 0};
        std::optional<std::array<std::uint8_t, 32>> pin;
        std::uint16_t mtu = 1280;
        bool system = false;
        bool ephemeral = false, accept_routes = false, discover_paths = false;
        bool allow_insecure_derp_for_tests = false;
        std::string exit_node_name;
        bool exit_node_allow_lan_access = true;
        std::vector<std::string> advertise_routes;
        std::optional<net::UdpEndpoint> stun_server;
        std::string stun_host;
        std::uint16_t stun_port = 0;
        std::optional<RelayConfig> relay;
        std::vector<RelayConfig> relay_candidates;
        std::optional<BootstrapDnsServer> bootstrap_server;
        std::shared_ptr<BootstrapLookupFn> bootstrap_dns;
        std::shared_ptr<relay::Server> bootstrap_relay_server;
        std::optional<std::size_t> bootstrap_relay_index;
        std::uint64_t config_generation = 0;
    };

    class SystemService {
        class Impl;
        std::unique_ptr<Impl> impl_;
        bool drained_ = true;
        friend auto make_system_service(Config) -> std::expected<std::unique_ptr<SystemService>, std::string>;
    public:
        explicit SystemService(std::unique_ptr<Impl> impl) noexcept;
        ~SystemService();
        SystemService(SystemService const&) = delete;
        auto operator=(SystemService const&) -> SystemService& = delete;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        [[nodiscard]] auto device_name() const -> std::string;
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto stop() noexcept -> void;
    };

    auto run(Config const& config, bool check, bool resolve) -> int;
    auto make_userspace(Config) -> relay::MeshLink;
    auto make_system_service(Config) -> std::expected<std::unique_ptr<SystemService>, std::string>;
}
