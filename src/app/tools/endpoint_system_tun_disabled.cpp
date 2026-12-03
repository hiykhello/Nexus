// Disabled stub for EndpointSystemTunRuntime when system TUN endpoint features are inactive.
module cli.endpoint_system_tun;
import std;
import config;
import relay;

namespace cli {
    struct EndpointSystemTunRuntime::Impl {};
    EndpointSystemTunRuntime::EndpointSystemTunRuntime() = default;
    EndpointSystemTunRuntime::~EndpointSystemTunRuntime() = default;
    EndpointSystemTunRuntime::EndpointSystemTunRuntime(EndpointSystemTunRuntime&&) noexcept = default;
    auto EndpointSystemTunRuntime::operator=(EndpointSystemTunRuntime&&) noexcept
        -> EndpointSystemTunRuntime& = default;

    auto EndpointSystemTunRuntime::configure_endpoint(config::NamedEndpoint const& ep, config::Config const&,
                                                      std::uint64_t) -> std::expected<void, std::string> {
        return std::unexpected("system TUN endpoint '" + ep.name + "' is unavailable in this build");
    }
    auto EndpointSystemTunRuntime::start(std::shared_ptr<relay::Server>) -> std::expected<void, std::string> {
        return {};
    }
    auto EndpointSystemTunRuntime::has_endpoints() const noexcept -> bool { return false; }
    auto EndpointSystemTunRuntime::endpoint_count() const noexcept -> std::size_t { return 0; }
    auto EndpointSystemTunRuntime::endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
    auto EndpointSystemTunRuntime::endpoint_status(std::string_view) const
        -> std::optional<EndpointSystemTunStatus> {
        return std::nullopt;
    }
    auto EndpointSystemTunRuntime::healthy() const noexcept -> bool { return true; }
    auto EndpointSystemTunRuntime::failure() const -> std::optional<std::string> { return std::nullopt; }
    auto EndpointSystemTunRuntime::begin_drain() noexcept -> void {}
    auto EndpointSystemTunRuntime::drained() const noexcept -> bool { return true; }
    auto EndpointSystemTunRuntime::stop() noexcept -> void {}
}
