module cli.dns_transports;
import std;
import config;
import dns.corosio_query;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import cli.dns_proxy_quic;
import cli.dns_proxy_https;
import cli.dns_https3;
import cli.dns_proxy_tls;
import state.core;
import state.serde;
import tls.certificate_trust;

namespace cli {
    auto dns_system_trust_identity() -> std::expected<std::string, std::string> {
        auto anchors = tls::load_shared_system_trust_bundle();
        if (!anchors) return std::unexpected("cannot read DNS cache system trust identity");
        if ((*anchors)->views.empty()) return std::unexpected("empty DNS cache system trust identity");
        if ((*anchors)->views.size() == 1 && tls::detail::is_os_delegated_anchor((*anchors)->views[0])) {
            auto fp = tls::detail::os_delegated_trust_fingerprint();
            if (!fp) return std::string{};
            ::state::Bytes tagged;
            constexpr std::string_view prefix = "nx-os-trust-v1:";
            tagged.reserve(prefix.size() + fp->size());
            tagged.append_range(std::as_bytes(std::span(prefix)));
            tagged.append_range(std::as_bytes(std::span(*fp)));
            auto hash = ::state::fingerprint(tagged);
            return std::string(reinterpret_cast<char const*>(hash.data()), hash.size());
        }
        ::state::Bytes combined;
        std::size_t total = 0;
        for (auto const& v : (*anchors)->views) total += 4 + v.size();
        combined.reserve(total);
        for (auto const& v : (*anchors)->views) {
            ::state::append_le(combined, v.size(), 4);
            combined.append_range(std::as_bytes(v));
        }
        auto hash = ::state::fingerprint(combined);
        return std::string(reinterpret_cast<char const*>(hash.data()), hash.size());
    }
    auto prepare_encrypted_dns_transport(config::DnsTls const& profile,config::TcpSocketOptions const& options,
        std::optional<std::chrono::milliseconds> connect_timeout,std::optional<std::size_t> proxy_outbound,
        dns::detail::TransportSnapshotRef snapshot)
        -> std::expected<dns::detail::ProtectedQuery,std::string> {
        switch (profile.transport) {
        case config::DnsSecurity::tls:
            if (proxy_outbound)
                return prepare_proxy_tls(profile.server_name,profile.ca_file,*proxy_outbound,snapshot);
            return dns::make_tls_query(profile.server_name,profile.ca_file,options,connect_timeout.value_or(std::chrono::seconds(5)));
        case config::DnsSecurity::https:
            if (proxy_outbound)
                return prepare_proxy_https(profile.server_name,profile.ca_file,profile.path,*proxy_outbound,snapshot);
            return dns::make_https_query(profile.server_name,profile.ca_file,profile.path,options,connect_timeout);
        case config::DnsSecurity::https3:
            return prepare_dns_https3(profile.server_name,profile.ca_file,profile.path,options.binding,connect_timeout,proxy_outbound,snapshot);
        case config::DnsSecurity::quic:
            if (proxy_outbound)
                return prepare_proxy_quic(profile.server_name,profile.ca_file,*proxy_outbound,profile.early_data,snapshot);
            return dns::make_quic_query(profile.server_name,profile.ca_file,options.binding,connect_timeout.value_or(std::chrono::seconds(5)),profile.early_data);
        }
        std::unreachable();
    }
}
