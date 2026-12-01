module relay;
import std;
import xhttp.config;
import corosio;

namespace relay {
    class Xhttp3Inbound {};

    auto make_vless_xhttp_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>, xhttp::Profile,
        std::optional<RealityInbound>, InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("VLESS XHTTP inbound is unavailable in this build");
    }

    auto Server::prepare_xhttp3(std::string_view, std::string_view, std::span<std::string const>,
        std::span<std::string const>, xhttp::Profile) -> std::expected<void, std::string> {
        return std::unexpected("VLESS XHTTP HTTP/3 inbound is unavailable in this build");
    }

    auto Server::start_xhttp3(corosio::endpoint) -> std::expected<std::uint16_t, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }

    auto Server::drain_xhttp3() noexcept -> void {}
    auto Server::stop_xhttp3() noexcept -> void {}
    auto Server::xhttp3_drained() const noexcept -> bool { return true; }
}
