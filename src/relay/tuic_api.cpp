module relay;
import std;
import proxy.v4;

namespace relay {
    auto Server::add_tuic(std::string_view host,std::uint16_t port,std::string_view uuid_file,std::string_view password_file,
        std::string_view server_name,std::string_view ca_file,TlsKeyExchange exchange,TlsFingerprint fingerprint,
        std::string_view cc,bool udp_over_stream,std::uint32_t heartbeat_ms,std::uint32_t handshake_ms,
        std::uint32_t idle_ms,std::size_t native_bytes,std::optional<std::size_t> bootstrap,
        std::uint32_t timeout_ms,TcpSocketOptions options,QuicEchOptions const& ech,std::span<std::array<std::uint8_t,32> const> pins,bool zero_rtt_handshake,std::optional<net::finalmask::Config> finalmask) -> std::expected<std::size_t,std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_TUIC
        if (outbounds.size()>=max_tunnel_outbounds) return std::unexpected("too many tunnel outbounds");
        if (bootstrap && (!dns_routing || *bootstrap>=dns_routing->resolver_count())) return std::unexpected("invalid bootstrap resolver");
        auto factory=make_tuic_factory(host,port,uuid_file,password_file,server_name,ca_file,exchange,fingerprint,cc,udp_over_stream,heartbeat_ms,handshake_ms,idle_ms,native_bytes,bootstrap,timeout_ms,options,ech,dns_routing.has_value(),pins,zero_rtt_handshake,std::move(finalmask));
        if (!factory) return std::unexpected(factory.error());
        auto index=outbounds.size()+2; outbounds.push_back(std::move(*factory));
        if (bootstrap && (!max_bootstrap_index || *bootstrap>*max_bootstrap_index)) max_bootstrap_index=bootstrap;
        return index;
#else
        (void)host; (void)port; (void)uuid_file; (void)password_file; (void)server_name; (void)ca_file;
        (void)exchange; (void)fingerprint; (void)cc; (void)udp_over_stream; (void)heartbeat_ms; (void)handshake_ms;
        (void)idle_ms; (void)native_bytes; (void)bootstrap; (void)timeout_ms; (void)options; (void)ech; (void)pins; (void)zero_rtt_handshake; (void)finalmask;
        return std::unexpected("TUIC outbound is not available in this build");
#endif
    }
}
