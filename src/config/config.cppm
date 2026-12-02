export module config;
import std;
export import utility;
import logging.options;
import platform.socket_options;
import platform.ip_address;
import rules;
export import dns.policy;
export import quic.receive_windows;
export import xhttp.config;
export import config.extra_types;
export import config.dns_extra_types;
export import config.group_types;
export import config.tun_types;
export import config.listen_types;
export import config.routing_defaults_types;
export namespace config {
    struct TransparentStringHash {
        using is_transparent = void;
        auto operator()(std::string_view sv) const noexcept -> std::size_t { return std::hash<std::string_view>{}(sv); }
        auto operator()(std::string const& s) const noexcept -> std::size_t { return std::hash<std::string_view>{}(s); }
    };
    struct TransparentStringEq {
        using is_transparent = void;
        auto operator()(std::string_view a, std::string_view b) const noexcept -> bool { return a == b; }
    };
    template<class V>
    using FlatNameMap = std::unordered_map<std::string, V, TransparentStringHash, TransparentStringEq>;
    using TcpSocketOptions=platform::TcpSocketOptions;
    enum class RuleFormat { kdl, beve, srs, nxmm, json, domain_list, ipcidr_list, classical, adguard };
    struct BlockRules {
        std::string path;
        RuleFormat format = RuleFormat::kdl;
        bool ip_cidr_match_source = false;
        std::optional<rules::RuleSet> inline_rules{};
        std::string inline_kdl{}, url{}, http_client{}, sha256{};
        std::uint32_t update_interval_ms = 0;
    };
    enum class OrderedTcpAction { sniff,resolve,route,reject,route_options,hijack_dns,bypass };
    enum class OrderedTcpDomain { explicit_target,fakeip,reverse_dns,sniffed };
    struct OrderedTcpRule { std::optional<BlockRules> file; OrderedTcpAction action; OrderedTcpDomain domain; std::size_t outbound=0; std::uint32_t connect_timeout_ms=0; std::optional<std::string> outbound_name{}; bool route_only=false; rules::RuleSet predicates{}; std::optional<std::string> set_tag{}; rules::RejectMethod reject_method=rules::RejectMethod::default_rst; bool reject_no_drop=false, tls_record_fragment=false; std::uint16_t tls_fragment_min=0, tls_fragment_max=0; std::array<std::uint8_t,64> tcp_prefix{}; std::uint8_t tcp_prefix_len=0; std::uint32_t udp_timeout_ms=0; bool udp_adaptive_timeout=false; std::optional<std::string> override_address{}; std::uint16_t override_port=0; std::uint32_t tls_fragment_fallback_delay_ms=0; OrderedTcpActionExtra extra{}; };
    struct OrderedTcpConfig { std::uint32_t sniff_timeout_ms; bool skip_unknown; bool udp; std::vector<OrderedTcpRule> rules; std::vector<std::pair<std::string,BlockRules>> sets; };
    struct OutboundTlsExtras {
        std::vector<std::array<std::uint8_t,32>> certificate_sha256;
        QuicEchOptions ech;
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        [[nodiscard]] auto empty() const noexcept -> bool {
            return certificate_sha256.empty() && !ech.dns && ech.config_file.empty() && ech.query_server_name.empty() &&
                !tls_fragment.enabled && !tls_fragment.record_fragment && alpn.empty();
        }
    };
    struct VlessOutbound {
        struct Reality { std::array<std::uint8_t,32> public_key{}; std::array<std::uint8_t,8> short_id{}; };
        std::string host;
        std::uint16_t port = 0;
        utility::SharedString uuid_file;
        std::string server_name;
        utility::SharedString ca_file;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        bool vision = false, packetaddr = false, fixed_udp = false;
        std::optional<bool> tcp_fast_open;
        std::optional<std::uint16_t> record_size_limit;
        std::uint32_t connect_timeout_ms = 10000;
        utility::IndirectOptional<Reality> reality;
        utility::IndirectOptional<std::string> bootstrap_resolver;
        std::optional<std::size_t> bootstrap_index;
        utility::IndirectOptional<std::string> detour;
        std::optional<std::size_t> detour_index;
        utility::IndirectOptional<TcpSocketOptions> tcp_options;
        utility::IndirectOptional<OutboundTlsExtras> tls_extras;
        utility::IndirectOptional<HttpUpgradeTransport> transport;
        utility::IndirectOptional<GrpcTransport> grpc;
        utility::IndirectOptional<xhttp::Profile> xhttp;
        utility::IndirectOptional<MultiplexConfig> multiplex;

        [[nodiscard]] auto effective_tcp_options() const noexcept -> TcpSocketOptions const& {
            static TcpSocketOptions const kDefault{};
            return tcp_options ? *tcp_options : kDefault;
        }
        [[nodiscard]] auto mutable_tcp_options() -> TcpSocketOptions& {
            if (!tcp_options) tcp_options.emplace();
            return *tcp_options;
        }
        [[nodiscard]] auto effective_ech() const noexcept -> QuicEchOptions const& {
            static QuicEchOptions const kDefault{};
            return tls_extras ? tls_extras->ech : kDefault;
        }
        [[nodiscard]] auto effective_tls_fragment() const noexcept -> OutboundTlsFragment const& {
            static OutboundTlsFragment const kDefault{};
            return tls_extras ? tls_extras->tls_fragment : kDefault;
        }
        [[nodiscard]] auto effective_certificate_sha256() const noexcept -> std::span<std::array<std::uint8_t,32> const> {
            return tls_extras ? std::span<std::array<std::uint8_t,32> const>{tls_extras->certificate_sha256}
                              : std::span<std::array<std::uint8_t,32> const>{};
        }
        [[nodiscard]] auto effective_alpn() const noexcept -> std::span<std::string const> {
            return tls_extras ? std::span<std::string const>{tls_extras->alpn} : std::span<std::string const>{};
        }
        [[nodiscard]] auto mutable_tls_extras() -> OutboundTlsExtras& {
            if (!tls_extras) tls_extras.emplace();
            return *tls_extras;
        }
    };
    struct NamedVlessOutbound { std::string name; VlessOutbound config; };
    struct ShadowsocksOutbound {
        std::string host; std::uint16_t port = 0; std::string method, key_file;
        bool udp_over_tcp = false,udp_native = false;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver;
        std::optional<std::size_t> bootstrap_index;
        std::optional<std::string> detour;
        std::optional<std::size_t> detour_index;
        TcpSocketOptions tcp_options;
        std::optional<bool> tcp_fast_open;
        std::vector<std::string> identity_key_files; std::optional<MultiplexConfig> multiplex;
    };
    struct NamedShadowsocksOutbound { std::string name; ShadowsocksOutbound config; };
    struct PasswordTlsOutbound {
        std::string host; std::uint16_t port=0;
        std::string password_file,server_name,ca_file; std::vector<std::array<std::uint8_t,32>> certificate_sha256;
        TlsKeyExchange key_exchange=TlsKeyExchange::x25519;
        TlsFingerprint fingerprint=TlsFingerprint::native;
        std::optional<std::uint16_t> record_size_limit;
        std::uint32_t connect_timeout_ms=10000;
        utility::IndirectOptional<std::string> bootstrap_resolver;
        std::optional<std::size_t> bootstrap_index;
        utility::IndirectOptional<std::string> detour;
        std::optional<std::size_t> detour_index;
        TcpSocketOptions tcp_options;
        std::optional<bool> tcp_fast_open;
        QuicEchOptions ech;
        utility::IndirectOptional<HttpUpgradeTransport> transport; utility::IndirectOptional<GrpcTransport> grpc; utility::IndirectOptional<MultiplexConfig> multiplex;
        OutboundTlsFragment tls_fragment{}; std::vector<std::string> alpn;
    };
    using TrojanOutbound=PasswordTlsOutbound;
    struct NamedTrojanOutbound { std::string name; TrojanOutbound config; };
    struct AnyTlsPool {
        std::size_t max_sessions=64,min_idle=0;
        std::uint32_t idle_timeout_ms=30000,check_interval_ms=30000;
    };
    struct AnyTlsOutbound { PasswordTlsOutbound connection; AnyTlsPool pool; };
    struct NamedAnyTlsOutbound { std::string name; AnyTlsOutbound config; };
    struct SnellOutbound {
        std::string host,psk_file;std::uint16_t port=0;std::uint8_t version=4;std::optional<std::string> user_file,bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;std::uint32_t connect_timeout_ms=10000;TcpSocketOptions tcp_options;
        std::optional<bool> tcp_fast_open;bool http_obfs=false,reuse=false;std::string obfs_host,obfs_uri; std::optional<MultiplexConfig> multiplex;
    };
    struct NamedSnellOutbound {std::string name;SnellOutbound config;};
    struct Hysteria2Outbound {PasswordTlsOutbound connection;Hysteria2Transport transport;};
    struct NamedHysteria2Outbound {std::string name;Hysteria2Outbound config;};
    struct ShadowTlsOutbound {
        PasswordTlsOutbound connection;
        bool strict_tls13=true;
    };
    struct NamedShadowTlsOutbound {std::string name;ShadowTlsOutbound config;};
    struct TuicOutbound {
        std::string host; std::uint16_t port=0;
        std::string uuid_file,password_file,server_name,ca_file; std::vector<std::array<std::uint8_t,32>> certificate_sha256;
        TlsKeyExchange key_exchange=TlsKeyExchange::x25519;
        TlsFingerprint fingerprint=TlsFingerprint::native;
        std::string congestion_control="cubic";
        bool udp_over_stream=false;
        std::uint32_t heartbeat_ms=10000,handshake_timeout_ms=10000,idle_timeout_ms=60000,connect_timeout_ms=10000;
        std::size_t native_bytes=8*1024*1024;
        std::optional<std::string> bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;
        TcpSocketOptions tcp_options;
        QuicEchOptions ech;
        std::vector<std::string> alpn;
        bool zero_rtt_handshake=false;
    };
    struct NamedTuicOutbound {std::string name;TuicOutbound config;};
    struct MasqueOutbound {
        std::string host; std::uint16_t port=0;
        std::string authority,bearer_file,server_name,ca_file;
        std::vector<std::array<std::uint8_t,32>> certificate_sha256;
        std::vector<std::uint8_t> remote_public_key_spki;
        TlsKeyExchange key_exchange=TlsKeyExchange::x25519;
        TlsFingerprint fingerprint=TlsFingerprint::native;
        std::uint32_t handshake_timeout_ms=10000,idle_timeout_ms=300000,connect_timeout_ms=10000;
        std::size_t native_bytes=8*1024*1024;
        bool connect_ip=false;
        std::string path="/.well-known/masque/ip/*/*/",protocol="connect-ip";
        std::vector<std::pair<std::string,std::string>> connect_headers;
        std::uint16_t mtu=1280;
        std::optional<std::array<std::uint8_t,4>> local_v4;
        std::optional<std::array<std::uint8_t,16>> local_v6;
        std::optional<std::string> bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;
        TcpSocketOptions tcp_options;
        QuicEchOptions ech;
        std::vector<std::string> alpn;
    };
    struct NamedMasqueOutbound {std::string name;MasqueOutbound config;};
    struct WireGuardPeer {
        std::string host; std::uint16_t port=51820;
        std::string peer_public_key_file;
        std::optional<std::string> preshared_key_file;
        std::vector<std::string> allowed_ips;
        std::array<std::uint8_t,3> reserved{};
        bool warp=false;
        std::uint16_t keepalive_s=0;
    };
    struct WireGuardOutbound {
        std::string host; std::uint16_t port=51820;
        std::string private_key_file,peer_public_key_file;
        std::optional<std::string> preshared_key_file;
        std::array<std::uint8_t,4> local_v4{10,0,0,2}; bool has_v4=true;
        std::array<std::uint8_t,16> local_v6{}; bool has_v6=false;
        std::array<std::uint8_t,3> reserved{};
        bool warp=false;
        std::uint16_t mtu=1420,keepalive_s=0;
        std::uint32_t connect_timeout_ms=10000;
        std::optional<std::string> bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;
        TcpSocketOptions tcp_options;
        std::vector<WireGuardPeer> peers;
        bool on_demand=false;
        std::uint16_t idle_timeout_s=120;
    };
    struct NamedWireGuardOutbound {std::string name;WireGuardOutbound config;};
    struct NamedTailscaleOutbound { std::string name, endpoint_file; };
    enum class TcpProxyProtocol { socks5, http_connect };
    struct TcpProxyTls { std::string server_name,ca_file; std::vector<std::array<std::uint8_t,32>> certificate_sha256; TlsFingerprint fingerprint = TlsFingerprint::native; QuicEchOptions ech{}; OutboundTlsFragment tls_fragment{}; std::vector<std::string> alpn; };
    struct TcpProxyOutbound {
        TcpProxyProtocol protocol=TcpProxyProtocol::socks5;
        bool udp=false;
        HttpProxyVersion http_version=HttpProxyVersion::h1;
        std::size_t max_sessions=16;
        std::uint32_t handshake_timeout_ms=10000,idle_timeout_ms=60000;
        std::size_t native_bytes=8*1024*1024;
        std::optional<TcpProxyTls> tls;
        std::string host,username,password_file;
        std::uint16_t port=0;
        std::uint32_t connect_timeout_ms=10000;
        std::optional<std::string> bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;
        TcpSocketOptions tcp_options;
    };
    struct NamedTcpProxyOutbound { std::string name; TcpProxyOutbound config; };
    enum class DnsSecurity { tls, https, quic, https3 }; struct DnsTls {
        std::string server_name, ca_file;
        DnsSecurity transport=DnsSecurity::tls;
        std::string path;
        bool early_data=false;
        auto operator==(DnsTls const&) const -> bool = default;
    };
    struct DnsUpstream {
        std::array<std::uint8_t,16> address{};
        bool ipv6 = false;
        std::uint16_t port = 0;
        bool tcp = false;
        std::string host;
        std::optional<std::size_t> resolver;
        std::optional<DnsTls> tls{};
        std::optional<std::string> detour{};
        std::optional<std::size_t> detour_index{};
        bool detour_group=false;
        platform::SocketBinding binding{};
        auto operator==(DnsUpstream const&) const -> bool = default;
    };
    struct DnsServer {
        std::string name; std::optional<DnsUpstream> upstream;
        DnsServerKind kind=DnsServerKind::standard; std::string hosts_file, interface_name;
        std::vector<DnsHostEntry> hosts_entries;
        auto operator==(DnsServer const&) const -> bool = default;
    };
    using DnsRule=policy::DnsRule;
    enum class DnsStrategy { automatic, prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    struct DnsListen {std::array<std::uint8_t,16> address{};bool ipv6=false;std::uint16_t port=0;};
    struct DnsRuleFile {std::size_t rule;BlockRules file;};
    struct DnsFakeIp {
        std::uint32_t first, last, ttl_seconds;
        std::string state_directory;
        std::size_t upstream;
        bool per_mapping=false;
        std::optional<std::pair<std::array<std::uint8_t,12>,std::uint8_t>> ipv6{};
    };
    struct DnsPolicyView { std::string name; std::size_t final; };
    struct DnsRouting {
        std::optional<DnsListen> listen;
        std::optional<DnsFakeIp> fakeip;
        std::vector<DnsServer> servers;
        std::vector<DnsRule> rules;
        std::vector<DnsRuleFile> rule_files;
        std::size_t final;
        DnsStrategy strategy = DnsStrategy::automatic;
        bool disable_cache = false, independent_cache = false;
        bool edns = false;
        bool reverse_mapping = false;
        std::uint32_t cache_flush_interval_ms = 60000;
        std::string message_cache_policy, unified_cache_root;
        std::size_t unified_cache_bytes=0;
        std::string cache_rule_fingerprints;
        std::uint32_t optimistic_cache_seconds=0;
        std::vector<DnsPolicyView> views;
        [[nodiscard]] auto resolver_index(std::string_view name) const -> std::optional<std::size_t> {
            auto server=std::ranges::find(servers,name,&DnsServer::name);
            if (server!=servers.end()) return server-servers.begin();
            auto view=std::ranges::find(views,name,&DnsPolicyView::name);
            if (view!=views.end()) return servers.size()+(view-views.begin());
            return {};
        }
    };
    enum class HttpProtocol { http1, http2, http3, automatic };
    struct NamedHttpClient {
        std::string name, outbound, resolver, ca_file;
        std::uint32_t timeout_ms=10000;
        std::size_t max_bytes=1024*1024;
        std::size_t resolver_index=0, outbound_index=0;
        HttpProtocol protocol=HttpProtocol::http1;
        std::string ech_config_file;
        std::optional<std::size_t> max_udp_payload;
        std::vector<std::pair<std::string,std::string>> headers;
        TlsFingerprint fingerprint=TlsFingerprint::native;
        TlsKeyExchange key_exchange=TlsKeyExchange::x25519;
        std::optional<std::uint16_t> record_size_limit;
        std::optional<bool> disable_path_mtu_discovery;
        unsigned max_redirects=0;
    };
    struct StateOptions {
        std::string directory, cache_directory;
        std::size_t dns_cache_max_bytes=4*1024*1024, ruleset_cache_max_bytes=64*1024*1024;
        bool fakeip_per_mapping=false;
    };
    struct Config {
        std::optional<StateOptions> state;
        std::optional<logging::Config> log;
        std::vector<std::string> log_protected_paths;
        std::vector<NamedHttpClient> http_clients;
        std::string default_http_client;
        std::vector<InboundConfig> inbounds;
        unsigned workers = 1, host_parallelism = 1;
        std::optional<unsigned> workers_clamped_from;
        std::optional<std::uint32_t> sessions_per_listener;
        std::optional<std::uint32_t> tcp_splice_pipes;
        std::optional<std::uint32_t> shutdown_grace_ms;
        std::string control_socket;
        std::optional<std::uint32_t> control_read_uid;
        std::string selector_state_directory;
        std::optional<ControlHttpConfig> control_http;
        std::optional<OrderedTcpConfig> ordered_tcp;
        std::size_t default_outbound = 0;
        std::string default_outbound_name, direct_outbound_name, global_outbound_name;
        std::optional<std::string> block_outbound_name;
        std::uint32_t direct_connect_timeout_ms = 10000;
        TcpSocketOptions direct_tcp_options;
        std::optional<platform::network::Policy> direct_network;
        std::vector<NamedVlessOutbound> vless_outbounds;
        std::vector<NamedShadowsocksOutbound> shadowsocks_outbounds;
        std::vector<NamedTrojanOutbound> trojan_outbounds;
        std::vector<NamedAnyTlsOutbound> anytls_outbounds;
        std::vector<NamedHysteria2Outbound> hysteria2_outbounds;
        std::vector<NamedSnellOutbound> snell_outbounds;
        std::vector<NamedShadowTlsOutbound> shadowtls_outbounds;
        std::vector<NamedTuicOutbound> tuic_outbounds;
        std::vector<NamedMasqueOutbound> masque_outbounds;
        std::vector<NamedWireGuardOutbound> wireguard_outbounds; std::vector<NamedSshOutbound> ssh_outbounds;
        std::vector<NamedNaiveOutbound> naive_outbounds; std::vector<NamedOpenVpnOutbound> openvpn_outbounds; std::vector<NamedOpenConnectOutbound> openconnect_outbounds;
        std::vector<NamedTailscaleOutbound> tailscale_outbounds;
        std::vector<NamedTcpProxyOutbound> tcp_proxy_outbounds;
        std::vector<OutboundSelector> selectors;
        FlatNameMap<std::uint32_t> physical_index;
        FlatNameMap<std::uint32_t> selector_index;
        FlatNameMap<std::string> outbound_display_names;
        [[nodiscard]] auto outbound_display_name(std::string_view tag) const noexcept -> std::string_view {
            auto it = outbound_display_names.find(tag);
            return it == outbound_display_names.end() ? std::string_view{} : std::string_view(it->second);
        }
        [[nodiscard]] auto tunnel_count() const noexcept -> std::size_t {
            return vless_outbounds.size()+shadowsocks_outbounds.size()+trojan_outbounds.size()+
                anytls_outbounds.size()+hysteria2_outbounds.size()+snell_outbounds.size()+
                shadowtls_outbounds.size()+tuic_outbounds.size()+masque_outbounds.size()+
                wireguard_outbounds.size()+ssh_outbounds.size()+naive_outbounds.size()+openvpn_outbounds.size()+openconnect_outbounds.size()+
                tailscale_outbounds.size()+tcp_proxy_outbounds.size();
        }
        std::optional<DnsRouting> dns;
        std::optional<CertificateConfig> certificate; std::optional<NtpConfig> ntp; ServicesConfig services; std::vector<ProxyProviderConfig> proxy_providers;
        RoutingDefaults defaults{};
    };
    [[nodiscard]] auto reselect_outbounds(Config const& running,Config const& requested)
        -> std::expected<Config,std::string>;
    [[nodiscard]] auto configured_outbound_index(Config const&,std::string_view) -> std::optional<std::size_t>;
    [[nodiscard]] auto distributed_outbound_index(Config const&,std::string_view) -> std::optional<std::size_t>;
    [[nodiscard]] auto outbound_distribution(Config const&) -> std::shared_ptr<rules::OutboundDistribution const>;
    [[nodiscard]] auto selected_outbound(Config const&,std::string_view) noexcept -> std::string_view;
    inline constexpr std::size_t max_config_bytes = 8u * 1024 * 1024, max_tunnel_outbounds = 65535;
    enum class ReloadIdentity { full, dns_policy, process, tun_live }; struct ReloadIdentities { std::string full, dns_policy, process, tun_live; };
    [[nodiscard]] auto reload_identity(std::string_view input,ReloadIdentity scope=ReloadIdentity::full) -> std::expected<std::string,std::string>;
    [[nodiscard]] auto reload_identities(std::string_view input) -> std::expected<ReloadIdentities,std::string>;
    [[nodiscard]] auto detect_host_parallelism() noexcept -> unsigned;
    [[nodiscard]] auto validate_workers_spec(std::string_view spec) noexcept -> bool;
    [[nodiscard]] auto resolve_workers_spec(std::string_view spec, std::optional<unsigned> max_cap, unsigned host_parallelism) -> std::expected<unsigned, std::string>;
    [[nodiscard]] auto parse_kdl(std::string_view input) -> std::expected<Config, std::string>; [[nodiscard]] auto parse_provider_manifest(std::string_view input) -> std::expected<Config, std::string>;
    auto outbound_index(Config const&,std::string_view,std::optional<std::string> const&,std::string_view) -> std::optional<std::size_t>;
    auto bind_outbound_selectors(Config&,std::string_view,std::optional<std::string> const&) -> std::expected<void,std::string>;
    auto bind_outbound_dependencies(Config&,std::string_view,std::optional<std::string> const&) -> std::expected<void,std::string>;
}
