module cli.udp_enabled;
import std;
import cli.route_files;
import config;
import cli.dns_transports;
import rules;
import rules.rule_input;
import relay;
import relay.principal_limits;
import shadowsocks.key;
import shadowsocks.identity;
import ss_udp.shared_coordinator;
import ss_udp.ordered_sender;

namespace cli {
    std::atomic<ShadowsocksUdpRuntime::UndrainedNode*> ShadowsocksUdpRuntime::undrained_head_{nullptr};
    std::atomic<bool> ShadowsocksUdpRuntime::undrained_fallback_shared_io_{false};

    auto ShadowsocksUdpRuntime::resize(std::size_t count, bool has_shadowsocks) -> void {
        if (has_shadowsocks) keys_.resize(count);
    }

    auto ShadowsocksUdpRuntime::remember(std::size_t index, std::span<std::uint8_t const> bytes,
        std::span<relay::ShadowsocksUserKey const> users) -> void {
        auto keys = std::make_unique<ListenerKeys>();
        std::ranges::copy(bytes, keys->primary.bytes.begin());
        keys->users.reserve(users.size());
        for (auto const& user : users) {
            auto& entry = keys->users.emplace_back();
            entry.name = user.name;
            std::ranges::copy(user.key, entry.secret.bytes.begin());
        }
        keys_[index] = std::move(keys);
    }

    auto ShadowsocksUdpRuntime::configure(config::Config const& config,
        std::span<rules::ProgramRule const> ordered_rules,
        relay::Server* parent, std::span<relay::Server* const> traffic, std::span<DnsProtection const> protection)
        -> std::expected<void, std::string> {
        if (config.ordered_tcp && !config.ordered_tcp->udp) { decltype(keys_){}.swap(keys_); return {}; }
        if (!std::ranges::any_of(config.inbounds, [](auto const& item) { return item.shadowsocks.has_value(); })) {
            return {};
        }
        if (!ingress_ && (dynamic_users_ || std::ranges::any_of(keys_, [](auto const& keys) { return keys && !keys->users.empty(); })))
            stage_admission(nullptr, 1);
        borrowed_server_cap_ = std::max(traffic.size(), config.inbounds.size());
        auto native_outbound = std::ranges::any_of(config.shadowsocks_outbounds, [](auto const& entry) { return entry.config.udp_native; });
        if (config.ordered_tcp || native_outbound || uses_proxy_dns(config.dns)) {
            if (!parent) return std::unexpected("UDP routing parent is unavailable");
            routing_ = std::make_unique<relay::Server>(relay::RoutingOnly{});
            routing_->inherit_routing(*parent, 0, 1);
            inbounds_ = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>(routing_->executor_context());
        } else if (parent && parent->uses_shared_context()) {
            inbounds_ = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>(parent->executor_context());
            shared_context_ = true;
            shared_io_ptr_ = &parent->executor_context();
        } else inbounds_ = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>();
        if (config.ordered_tcp || native_outbound) {
            auto program = rules::RouteProgram::compile(ordered_rules, 2 + config.tunnel_count());
            if (!program) return std::unexpected("UDP routing: " + program.error().message);
            auto policy = std::make_shared<rules::RouteProgram const>(std::move(*program));
            auto* ordered = config.ordered_tcp ? &*config.ordered_tcp : nullptr;
            if (!inbounds_->set_ordered(relay::udp_runtime::make_ordered_udp_sender(*routing_, std::move(policy),
                config.default_outbound, ordered && ordered->skip_unknown,
                std::chrono::milliseconds(ordered ? ordered->sniff_timeout_ms : 200))))
                return std::unexpected("cannot configure ordered UDP routing");
        }
        if (ingress_) inbounds_->set_ingress(*ingress_, generation_);
        if (!inbounds_->set_socket_binding(config.direct_tcp_options.binding))
            return std::unexpected("cannot configure UDP socket binding");
        dns_ = relay::udp_runtime::udp_dns_config(config);
        for (std::size_t index = 0; index < protection.size(); ++index)
            dns_->servers[index].protection = protection[index];
        for (std::size_t i = 0; i < config.inbounds.size(); ++i) {
            auto const& entry = config.inbounds[i];
            if (!entry.shadowsocks) continue;
            auto policy = rules::RouteProgram::compile_policy(ordered_rules, config.default_outbound,
                2 + config.tunnel_count(),
                rules::SourceMetadata::provided, entry.name, rules::AuthMetadata::provided);
            if (!policy) return std::unexpected("UDP routing: " + policy.error().message);
            auto size = entry.shadowsocks->method == "2022-blake3-aes-128-gcm" ? 16U : 32U;
            auto method = entry.shadowsocks->method == "2022-blake3-chacha20-poly1305" ?
                shadowsocks::CipherMethod::chacha20 : shadowsocks::CipherMethod::aes;
            auto const& keys = *keys_[i];
            auto primary = std::span(keys.primary.bytes).first(size);
            auto* traffic_listener = traffic.empty() ? nullptr : traffic[i];
            auto listen = relay::udp_runtime::make_udp_listen_endpoint(entry.port, entry.listen_ipv6, entry.listen_address);
            if (!listen) return std::unexpected("shadowsocks UDP: " + listen.error());
            if (keys.users.empty()) {
                if (method == shadowsocks::CipherMethod::aes && dynamic_users_) {
                    auto added = inbounds_->add_dynamic_base(primary, *listen, *policy, traffic_listener, dynamic_users_);
                    if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                    continue;
                }
                auto added = inbounds_->add(primary, *listen, *policy, traffic_listener, method);
                if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                continue;
            }
            if (method == shadowsocks::CipherMethod::aes && dynamic_users_) {
                auto added = inbounds_->add_dynamic_base(primary, *listen, *policy, traffic_listener, dynamic_users_);
                if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
            }
            auto identity = std::make_shared<shadowsocks::detail::UdpIdentitySecret const>(primary);
            auto* principals = traffic_listener ? traffic_listener->principal_policy() : nullptr;
            for (auto const& user : keys.users) {
                auto key = std::span(user.secret.bytes).first(size);
                auto added = inbounds_->add(key, *listen, *policy, traffic_listener, method,
                    shadowsocks::detail::UdpIdentityRoute{identity, shadowsocks::identity_hash(key), user.name,
                        principals ? principals->find(user.name) : nullptr});
                if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
            }
        }
        decltype(keys_){}.swap(keys_);
        return {};
    }

    auto ShadowsocksUdpRuntime::bind_shared_dns(relay::SharedDnsGeneration& generation, std::size_t group, std::size_t reader) -> bool {
        if (!inbounds_) return true;
        if (routing_ && !routing_->bind_shared_dns(generation, group, reader + 1)) return false;
        auto& setup = inbounds_->setup();
#ifdef NEXUS_DNS_RESPONSE
        if (::policy::dns_has_response_program(dns_->rules)) {
            auto* cache = generation.ensure_response_cache();
            if (!cache || !setup.bind_response_cache(*cache)) return false;
        }
#endif
        return setup.bind(generation.cache(), group, reader) &&
            setup.bind_coordinator(generation.coordinator(), generation.registry(), *dns_, dns_->optimistic_cache_seconds != 0, std::chrono::seconds(30)) &&
            setup.bind_local(generation.local_registry());
    }

    ShadowsocksUdpRuntime::~ShadowsocksUdpRuntime() {
        if (stop() || !inbounds_ || inbounds_->drained()) return;
        // Zero-allocation intrusive retention using pre-allocated UndrainedNode with reserved server capacity.
        if (auto* node = retention_slot_.release()) {
            node->shared_io_ptr = shared_io_ptr_;
            node->ingress = std::move(ingress_);
            node->dns = std::move(dns_);
            node->dynamic_users = std::move(dynamic_users_);
            node->routing = std::move(routing_);
            node->inbounds = std::move(inbounds_);
            auto* cur = undrained_head_.load(std::memory_order_relaxed);
            do {
                node->next = cur;
            } while (!undrained_head_.compare_exchange_weak(cur, node, std::memory_order_release, std::memory_order_relaxed));
            return;
        }
        (void)inbounds_.release(); (void)routing_.release();
        if (shared_io_ptr_) undrained_fallback_shared_io_.store(true, std::memory_order_release);
    }

    auto ShadowsocksUdpRuntime::prepare_retention_slot(std::size_t server_cap) -> bool {
        try {
            if (!retention_slot_) retention_slot_ = std::make_unique<UndrainedNode>();
            if (retention_slot_->servers.capacity() < server_cap) retention_slot_->servers.reserve(server_cap);
            return true;
        } catch (std::bad_alloc const&) {
            return false;
        }
    }

    auto ShadowsocksUdpRuntime::retain_dns_owner(std::unique_ptr<relay::SharedDnsGeneration> dns_gen) noexcept -> void {
        if (!dns_gen) return;
        if (retention_slot_ && !retention_slot_->dns_gen) retention_slot_->dns_gen = std::move(dns_gen);
        else if (inbounds_ && !inbounds_->drained()) (void)dns_gen.release();
    }

    auto ShadowsocksUdpRuntime::retain_server_owner(std::unique_ptr<relay::Server> server) noexcept -> void {
        if (!server) return;
        if (retention_slot_ && retention_slot_->servers.size() < retention_slot_->servers.capacity())
            retention_slot_->servers.push_back(std::move(server));
        else if (inbounds_ && !inbounds_->drained())
            (void)server.release();
    }

    auto ShadowsocksUdpRuntime::has_retained_shared_context(corosio::io_context const* ctx) noexcept -> bool {
        if (!ctx) return false;
        if (undrained_fallback_shared_io_.load(std::memory_order_acquire)) return true;
        for (auto* n = undrained_head_.load(std::memory_order_acquire); n; n = n->next)
            if (n->shared_io_ptr == ctx) return true;
        return false;
    }

    auto ShadowsocksUdpRuntime::start() -> std::expected<void, std::string> {
        if (inbounds_ && !prepare_retention_slot(borrowed_server_cap_))
            return std::unexpected("UDP runtime setup: out of memory");
        if (routing_) {
            auto prepared = routing_->prepare_routing(1);
            if (!prepared) { routing_->stop(); return std::unexpected("UDP routing setup: " + prepared.error().message()); }
            auto activated = routing_->activate_context();
            if (!activated) { routing_->stop(); return std::unexpected("UDP routing setup: " + activated.error().message()); }
            routing_active_ = true;
        }
        if (inbounds_) if (auto error = inbounds_->start(*dns_)) {
            (void)stop(); return std::unexpected("cannot listen for SS-2022 UDP: " + error.message());
        }
        return {};
    }

    auto ShadowsocksUdpRuntime::healthy() const noexcept -> bool { return !inbounds_ || inbounds_->healthy(); }
    auto ShadowsocksUdpRuntime::failed() const noexcept -> bool { return !healthy(); }
    auto ShadowsocksUdpRuntime::wait(std::chrono::milliseconds value) const noexcept -> std::chrono::milliseconds {
        if (!inbounds_ || shared_context_) return value;
        return std::min(value, std::chrono::milliseconds(2));
    }
    auto ShadowsocksUdpRuntime::poll(std::chrono::milliseconds wait) -> void {
        if (inbounds_) inbounds_->poll(wait);
    }
    auto ShadowsocksUdpRuntime::stop() noexcept -> bool {
        if (inbounds_ && !inbounds_->stop()) return false;
        if (routing_active_) { routing_->stop(); routing_active_ = false; }
        return true;
    }
}
