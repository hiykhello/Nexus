module relay;
import std;
import config;
import corosio;

namespace relay {
    struct ModernHttp3Inbound {};

    auto make_naive_h2_inbound_factory(config::NaiveInbound const&, InboundTlsRuntime const&)
        -> std::expected<InboundFactory, std::string> {
        return std::unexpected("NaiveProxy inbound is unavailable in this build");
    }

    auto make_http_modern_inbound_factory(config::HttpInbound const&, std::optional<Credentials> const&,
        InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("HTTP TLS inbound is unavailable in this build");
    }

    auto Server::prepare_modern_h3_naive(config::NaiveInbound const&) -> std::expected<void, std::string> {
        return std::unexpected("NaiveProxy HTTP/3 inbound is unavailable in this build");
    }

    auto Server::prepare_modern_h3_http(config::HttpInbound const&, std::optional<Credentials> const&)
        -> std::expected<void, std::string> {
        return std::unexpected("HTTP/3 inbound is unavailable in this build");
    }

    auto Server::start_modern_h3(corosio::endpoint) -> std::expected<std::uint16_t, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }

    auto Server::drain_modern_h3() noexcept -> void {}
    auto Server::stop_modern_h3() noexcept -> void {}
    auto Server::modern_h3_drained() const noexcept -> bool { return true; }
}
