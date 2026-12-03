// Non-Linux stub for OS-level MASQUE CONNECT-IP TUN host (userspace MASQUE client works cross-platform).
module cli.masque_tun;
import std;
import config;
import relay;

namespace cli::tun_enabled {
    struct MasqueTunHost::Impl {};
    MasqueTunHost::MasqueTunHost(config::TunInbound, config::MasqueOutbound, std::optional<std::string>) {}
    MasqueTunHost::MasqueTunHost(config::MasqueClientEndpoint const&, std::optional<std::string>) {}
    MasqueTunHost::~MasqueTunHost() = default;
    auto MasqueTunHost::start(relay::Server&) -> std::expected<std::string, std::string> {
        return std::unexpected("MASQUE system TUN endpoint is not supported on this platform (" +
            std::make_error_code(std::errc::operation_not_supported).message() + ")");
    }
    auto MasqueTunHost::start(std::shared_ptr<relay::Server>) -> std::expected<std::string, std::string> {
        return std::unexpected("MASQUE system TUN endpoint is not supported on this platform (" +
            std::make_error_code(std::errc::operation_not_supported).message() + ")");
    }
    auto MasqueTunHost::healthy() const noexcept -> bool { return true; }
    auto MasqueTunHost::failure() const -> std::optional<std::string> { return {}; }
    auto MasqueTunHost::stop() noexcept -> void {}
}
