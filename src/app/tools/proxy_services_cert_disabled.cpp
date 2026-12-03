module cli.proxy_services;
import std;

namespace cli::cert_provider_detail {
    auto make_credential_erased() -> std::shared_ptr<void> { return {}; }

    auto validate_credential_pem(std::string_view, std::string_view)
        -> std::expected<void, std::string> {
        return std::unexpected("TLS certificate-provider requires the tls build feature");
    }

    auto update_credential_pem(std::shared_ptr<void> const&, std::string_view, std::string_view)
        -> std::expected<std::uint64_t, std::string> {
        return std::unexpected("TLS certificate-provider requires the tls build feature");
    }

    auto credential_generation(std::shared_ptr<void> const&) noexcept -> std::uint64_t { return 0; }
}
