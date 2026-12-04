module cli.tailscale_endpoint;
import std;
import relay;

namespace cli::tailscale_endpoint {
    struct SystemService::Impl {};
    SystemService::SystemService(std::unique_ptr<Impl>) noexcept {}
    SystemService::~SystemService() = default;
    auto SystemService::healthy() const noexcept -> bool { return false; }
    auto SystemService::drained() const noexcept -> bool { return drained_; }
    auto SystemService::device_name() const -> std::string { return {}; }
    auto SystemService::failure() const -> std::optional<std::string> {
        return std::string("Tailscale endpoint is unavailable in this build");
    }
    auto SystemService::stop() noexcept -> void {}

    auto run(Config const&, bool, bool) -> int { return 1; }
    auto make_userspace(Config) -> relay::MeshLink { return {}; }
    auto make_system_service(Config) -> std::expected<std::unique_ptr<SystemService>, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
}
