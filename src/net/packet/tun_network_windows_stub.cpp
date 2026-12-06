module packet.tun_network_windows;
import std;

namespace packet {
    WindowsTunNetwork::WindowsTunNetwork() = default;
    WindowsTunNetwork::~WindowsTunNetwork() = default;
    WindowsTunNetwork::WindowsTunNetwork(WindowsTunNetwork&&) noexcept = default;
    auto WindowsTunNetwork::operator=(WindowsTunNetwork&&) noexcept -> WindowsTunNetwork& = default;
    auto WindowsTunNetwork::shutdown(bool) noexcept -> void { active_ = false; }
    auto WindowsTunNetwork::start(std::uint64_t, TunRoutePlan const&) -> std::expected<void, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto WindowsTunNetwork::stop() noexcept -> void { active_ = false; }
    auto WindowsTunNetwork::close_final() noexcept -> bool { return true; }
    auto WindowsTunNetwork::active() const noexcept -> bool { return active_; }
    auto WindowsTunNetwork::drained() const noexcept -> bool { return true; }
    auto WindowsTunNetwork::active_excludes() const -> std::vector<TunCidr> { return {}; }
    auto has_windows_physical_underlay_route(std::uint8_t, std::array<std::uint8_t, 16> const&) noexcept
        -> std::optional<bool> {
        return std::nullopt;
    }
}
