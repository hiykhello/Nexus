module relay;
import std;
import config;
namespace relay {
#ifndef NEXUS_ENABLE_SNELL
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> { return {}; }
#else
    auto make_snell_factory(config::SnellOutbound const&) -> std::expected<TunnelFactory, std::string>;
    auto make_snell_inbound_factory(config::SnellInbound const&, std::shared_ptr<SnellReplayRegistry>)
        -> std::expected<InboundFactory, std::string>;
#endif

    auto Server::add_snell(config::SnellOutbound const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_SNELL
        if (outbounds.size() >= max_tunnel_outbounds) return std::unexpected("too many tunnel outbounds");
        if (cfg.bootstrap_index && (!dns_routing || *cfg.bootstrap_index >= dns_routing->resolver_count()))
            return std::unexpected("invalid bootstrap resolver");
        auto factory = make_snell_factory(cfg);
        if (!factory) return std::unexpected(factory.error());
        auto index = outbounds.size() + 2;
        outbounds.push_back(std::move(*factory));
        if (cfg.bootstrap_index && (!max_bootstrap_index || *cfg.bootstrap_index > *max_bootstrap_index))
            max_bootstrap_index = cfg.bootstrap_index;
        return index;
#else
        (void)cfg;
        return std::unexpected("Snell outbound is not available in this build");
#endif
    }

    auto Server::add_snell(
        std::string_view host, std::uint16_t port, std::string_view psk, std::optional<std::string_view> user,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout, TcpSocketOptions options, bool fast_open,
        bool http_obfs, std::string_view obfs_host, std::string_view obfs_uri, bool reuse)
        -> std::expected<std::size_t, std::string> {
        config::SnellOutbound cfg{};
        cfg.host = std::string(host);
        cfg.port = port;
        cfg.psk_file = std::string(psk);
        cfg.version = 4;
        if (user) cfg.user_file = std::string(*user);
        cfg.bootstrap_index = bootstrap;
        cfg.connect_timeout_ms = timeout;
        cfg.tcp_options = std::move(options);
        cfg.tcp_fast_open = fast_open;
        cfg.http_obfs = http_obfs;
        cfg.obfs_mode = http_obfs ? config::SnellObfsMode::http : config::SnellObfsMode::none;
        cfg.obfs_host = std::string(obfs_host);
        cfg.obfs_uri = std::string(obfs_uri);
        cfg.reuse = reuse;
        return add_snell(cfg);
    }

    auto Server::prepare_snell_inbound(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef NEXUS_ENABLE_SNELL
        if (snell_inbound) return std::unexpected("Snell inbound is already configured");
        auto prepared = make_snell_inbound_factory(cfg, std::move(registry));
        if (!prepared) return std::unexpected(prepared.error());
        snell_inbound = std::move(*prepared);
        return {};
#else
        (void)cfg;
        (void)registry;
        return std::unexpected("Snell inbound is not available in this build");
#endif
    }

    auto Server::prepare_snell_inbound(
        std::string_view psk, std::optional<std::string_view> user, std::uint32_t window,
        std::shared_ptr<SnellReplayRegistry> registry, bool http_obfs) -> std::expected<void, std::string> {
        config::SnellInbound cfg{};
        cfg.psk_file = std::string(psk);
        cfg.version = 5;
        cfg.http_obfs = http_obfs;
        cfg.obfs_mode = http_obfs ? config::SnellObfsMode::http : config::SnellObfsMode::none;
        if (user) cfg.user_file = std::string(*user);
        cfg.replay_window_seconds = window;
        return prepare_snell_inbound(cfg, std::move(registry));
    }
}
