export module cli.outbounds;
import std;
import config;
import cli.dns_transports;
import relay;

export namespace cli {
    [[nodiscard]] auto build_relay_dns_routing(config::DnsRouting const&,
        std::span<DnsProtection const> = {},std::uint64_t config_generation = 0) -> relay::DnsRouting;
    auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    // Build all outbound TunnelFactories once per generation so multiple listeners
    // share one immutable SharedOutboundsHandle without duplicating profiles or credentials.
    [[nodiscard]] auto build_shared_outbounds(config::Config const&,std::span<DnsProtection const>,
        config::TorServiceConfig const* tor_service = nullptr,std::uint64_t config_generation = 0)
        -> std::expected<relay::SharedOutboundsHandle,std::string>;
    // Configure DNS routing and direct socket options on a server and attach a shared outbound table.
    auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        relay::SharedOutboundsHandle,std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    [[nodiscard]] auto outbound_secrets_fingerprint(config::Config const&) -> std::expected<std::string,std::string>;
    [[nodiscard]] auto masque_endpoint_secrets_fingerprint(config::Config const&) -> std::expected<std::string,std::string>;
}
