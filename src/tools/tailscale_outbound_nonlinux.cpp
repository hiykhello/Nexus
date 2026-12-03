// Non-Linux stub for tailscale-outbound (Linux-only Tailscale mesh endpoint).
module cli.tailscale_outbound;
import std;
import config;
import functional;
import relay;

namespace cli::tailscale_outbound {
    auto prepare_one(relay::Server&, config::TailscaleEndpoint const&, std::string_view, config::DnsRouting const*)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable on this platform");
    }

    auto resolve_dns_query(std::string_view, std::string_view, std::uint16_t, bool, bool) -> DnsQueryPlan {
        return DnsQueryPlan{.action = DnsAction::not_ready};
    }

    auto dns_metadata(std::string_view) -> DnsMetadata { return {}; }
    auto all_dns_metadata() -> DnsMetadata { return {}; }

    struct ScopedRegistryStaging::Impl {};
    ScopedRegistryStaging::ScopedRegistryStaging() = default;
    ScopedRegistryStaging::~ScopedRegistryStaging() = default;
    auto ScopedRegistryStaging::commit() -> void {}

    auto cert_state_dir(std::string_view) -> std::string { return {}; }
    auto cert_domains(std::string_view) -> std::vector<std::string> { return {}; }
    auto cert_get(std::string_view, std::string_view, std::int64_t, std::int64_t) -> std::optional<CertPem> {
        return std::nullopt;
    }
    auto cert_store(std::string_view, std::string_view, CertPem) -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable on this platform");
    }
    auto cert_set_dns_txt(std::string_view, std::string_view, std::string_view,
                          std::chrono::steady_clock::time_point,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        if (done) done(std::unexpected("Tailscale endpoint is unavailable on this platform"));
    }
}
