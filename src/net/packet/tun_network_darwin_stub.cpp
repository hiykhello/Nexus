module packet.tun_network_darwin;
import std;

namespace packet {
    DarwinTunNetwork::DarwinTunNetwork() = default;
    DarwinTunNetwork::~DarwinTunNetwork() = default;
    DarwinTunNetwork::DarwinTunNetwork(DarwinTunNetwork&&) noexcept = default;
    auto DarwinTunNetwork::operator=(DarwinTunNetwork&&) noexcept -> DarwinTunNetwork& = default;
    auto DarwinTunNetwork::shutdown(bool) noexcept -> void { active_ = false; }
    auto DarwinTunNetwork::start(std::string_view, TunRoutePlan const&) -> std::expected<void, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto DarwinTunNetwork::stop() noexcept -> void { active_ = false; }
    auto DarwinTunNetwork::close_final() noexcept -> bool { return true; }
    auto DarwinTunNetwork::active() const noexcept -> bool { return active_; }
    auto DarwinTunNetwork::drained() const noexcept -> bool { return true; }
    auto DarwinTunNetwork::active_excludes() const -> std::vector<TunCidr> { return {}; }
    auto has_darwin_physical_underlay_route(std::uint8_t, std::array<std::uint8_t, 16> const&) noexcept
        -> std::optional<bool> {
        return std::nullopt;
    }
}
