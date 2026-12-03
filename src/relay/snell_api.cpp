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
}
