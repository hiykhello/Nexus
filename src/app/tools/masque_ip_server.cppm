export module cli.masque_ip_server;
import std;
import config;
import functional;
import masque.ip_control;
import masque.ip_server;

export namespace cli::masque_enabled {
    struct MasqueUserspacePortHooks {
        using ReplyFn = functional::function_ref<void(std::span<std::uint8_t const>)>;
        using PacketFn = functional::move_only_function<void(std::span<std::uint8_t const>, ReplyFn)>;
        std::mutex mu;
        std::condition_variable cv;
        PacketFn on_packet;
        std::atomic<std::uint64_t> packets_in{0};
        std::atomic<std::uint64_t> packets_out{0};
        std::atomic<std::uint64_t> leases_acquired{0};
        std::atomic<std::uint64_t> leases_released{0};
        std::vector<masque::AddressEntry> last_leased;
        std::vector<masque::RouteEntry> last_routes;
    };

    auto make_ip_server_port(config::MasqueIpInbound const&, config::MasqueInbound const&,
                             std::uint16_t mtu = masque::ip_server_mtu) ->
        std::expected<masque::IpServerPort, std::string>;
    auto make_system_endpoint_ip_server_port(config::MasqueServerEndpoint const&) ->
        std::expected<masque::IpServerPort, std::string>;
    auto make_userspace_ip_server_port(config::MasqueServerEndpoint const&,
        std::shared_ptr<MasqueUserspacePortHooks> hooks = {}) ->
        std::expected<masque::IpServerPort, std::string>;
    auto make_endpoint_ip_server_port(config::MasqueServerEndpoint const&,
        std::shared_ptr<MasqueUserspacePortHooks> hooks = {}) ->
        std::expected<masque::IpServerPort, std::string>;
}
