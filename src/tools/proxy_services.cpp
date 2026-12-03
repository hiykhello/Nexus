module cli.proxy_services;
import std;
import cli.tailscale_outbound;
import config;
import functional;
import logging;
import logging.cli;

namespace cli {
    namespace {
        struct ProviderRegistry {
            mutable std::mutex mu;
            std::unordered_map<std::string, std::shared_ptr<void>> entries;
        };

        auto provider_registry() -> ProviderRegistry& {
            static ProviderRegistry reg;
            return reg;
        }

        struct TailscaleCertProviderState {
            std::string name;
            std::string endpoint_tag;
            std::shared_ptr<void> credential;
            std::uint64_t last_poll_ms = 0;
            std::size_t last_cert_hash = 0;
            std::int64_t last_not_after = 0;

            auto sync_now(std::string_view sni, logging::Runtime* logs) -> std::expected<bool, std::string> {
                auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                std::optional<tailscale_outbound::CertPem> found;
                if (!sni.empty()) {
                    found = tailscale_outbound::cert_get(endpoint_tag, sni, now_epoch);
                } else {
                    for (auto const& dom : tailscale_outbound::cert_domains(endpoint_tag)) {
                        found = tailscale_outbound::cert_get(endpoint_tag, dom, now_epoch);
                        if (found) break;
                    }
                }
                if (!found) return false;
                auto h = std::hash<std::string_view>{}(found->cert_pem);
                if (h == last_cert_hash && found->not_after_epoch == last_not_after &&
                    cert_provider_detail::credential_generation(credential) > 0) {
                    return false;
                }
                auto gen = cert_provider_detail::update_credential_pem(credential, found->cert_pem, found->key_pem);
                if (!gen) return std::unexpected(gen.error());
                last_cert_hash = h;
                last_not_after = found->not_after_epoch;
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "Tailscale certificate-provider '{}' updated from endpoint '{}' (generation={})",
                        name, endpoint_tag, *gen);
                }
                return true;
            }
        };

        auto tick_tailscale_cert_provider(void* raw, std::uint64_t now_ms, logging::Runtime& logs) noexcept -> void {
            auto* st = static_cast<TailscaleCertProviderState*>(raw);
            if (!st) return;
            if (st->last_poll_ms != 0 && now_ms - st->last_poll_ms < 500) return;
            st->last_poll_ms = now_ms;
            try { (void)st->sync_now({}, &logs); } catch (...) {}
        }
    }

    auto CertificateProviderScope::prepare(std::span<config::CertificateProviderConfig const> providers)
        -> std::expected<void, std::string> {
        clear();
        for (auto const& cp : providers) {
            if (cp.name.empty()) return std::unexpected("certificate-provider name must not be empty");
            auto cred = cert_provider_detail::make_credential_erased();
            if (!cred) return std::unexpected("certificate-provider '" + cp.name + "' requires the tls build feature");
            {
                auto& reg = provider_registry();
                std::lock_guard lk(reg.mu);
                reg.entries[cp.name] = cred;
            }
            owned_.emplace_back(cp.name, std::move(cred));
        }
        return {};
    }

    auto CertificateProviderScope::find(std::string_view name) const -> std::shared_ptr<void> {
        for (auto const& [k, v] : owned_) {
            if (k == name) return v;
        }
        return {};
    }

    auto CertificateProviderScope::clear() noexcept -> void {
        if (owned_.empty()) return;
        auto& reg = provider_registry();
        std::lock_guard lk(reg.mu);
        for (auto const& [k, v] : owned_) {
            auto it = reg.entries.find(k);
            if (it != reg.entries.end() && it->second == v) reg.entries.erase(it);
        }
        owned_.clear();
    }

    auto resolve_certificate_provider(std::string_view name, std::shared_ptr<void> const& acme_credential)
        -> std::shared_ptr<void> {
        if (name.empty()) return {};
        if (name == "acme" && acme_credential) return acme_credential;
        auto& reg = provider_registry();
        std::lock_guard lk(reg.mu);
        auto it = reg.entries.find(std::string(name));
        return it == reg.entries.end() ? nullptr : it->second;
    }

    auto init_tailscale_certificate_provider(config::CertificateProviderConfig const& cfg, logging::Runtime& logs,
                                             std::shared_ptr<void> shared_credential)
        -> std::expected<ServiceHandle, std::string> {
        if (cfg.kind != config::CertificateProviderKind::tailscale)
            return std::unexpected("unsupported certificate-provider kind");
        if (cfg.endpoint_tag.empty())
            return std::unexpected("Tailscale certificate-provider '" + cfg.name + "' requires endpoint tag");
        auto cred = shared_credential ? std::move(shared_credential) : cert_provider_detail::make_credential_erased();
        if (!cred)
            return std::unexpected("Tailscale certificate-provider '" + cfg.name + "' requires the tls build feature");
        auto st = std::make_unique<TailscaleCertProviderState>(
            TailscaleCertProviderState{cfg.name, cfg.endpoint_tag, std::move(cred)});
        (void)st->sync_now({}, &logs);
        return ServiceHandle::create(std::move(st), &tick_tailscale_cert_provider);
    }

    auto tailscale_cert_provider_credential_erased(ServiceHandle const& handle) noexcept -> std::shared_ptr<void> {
        auto const* st = static_cast<TailscaleCertProviderState const*>(handle.state.get());
        return st ? st->credential : nullptr;
    }

    auto tailscale_cert_provider_generation(ServiceHandle const& handle) noexcept -> std::uint64_t {
        auto const* st = static_cast<TailscaleCertProviderState const*>(handle.state.get());
        return st ? cert_provider_detail::credential_generation(st->credential) : 0;
    }

    auto tailscale_cert_provider_domains(ServiceHandle const& handle) -> std::vector<std::string> {
        auto const* st = static_cast<TailscaleCertProviderState const*>(handle.state.get());
        return st ? tailscale_outbound::cert_domains(st->endpoint_tag) : std::vector<std::string>{};
    }

    auto tailscale_cert_provider_sync(ServiceHandle& handle, std::string_view sni) -> std::expected<bool, std::string> {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) return std::unexpected("Tailscale certificate-provider handle is empty");
        return st->sync_now(sni, nullptr);
    }

    auto tailscale_cert_provider_install_pem(
        ServiceHandle& handle, std::string_view domain, std::string_view cert_pem, std::string_view key_pem,
        std::int64_t not_before_epoch, std::int64_t not_after_epoch) -> std::expected<std::uint64_t, std::string> {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) return std::unexpected("Tailscale certificate-provider handle is empty");
        tailscale_outbound::CertPem cert;
        cert.cert_pem.assign(cert_pem);
        cert.key_pem.assign(key_pem);
        cert.not_before_epoch = not_before_epoch;
        cert.not_after_epoch = not_after_epoch;
        cert.domains.emplace_back(domain);
        if (auto stored = tailscale_outbound::cert_store(st->endpoint_tag, domain, std::move(cert)); !stored)
            return std::unexpected(stored.error());
        auto updated = cert_provider_detail::update_credential_pem(st->credential, cert_pem, key_pem);
        if (!updated) return std::unexpected(updated.error());
        st->last_cert_hash = std::hash<std::string_view>{}(cert_pem);
        st->last_not_after = not_after_epoch;
        return *updated;
    }

    auto tailscale_cert_provider_set_dns01(
        ServiceHandle& handle, std::string_view domain, std::string_view txt_value,
        std::chrono::steady_clock::time_point deadline,
        functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) {
            if (done) done(std::unexpected("Tailscale certificate-provider handle is empty"));
            return;
        }
        tailscale_outbound::cert_set_dns_txt(st->endpoint_tag, domain, txt_value, deadline, std::move(done));
    }

    auto OptionalServicesRuntime::start(config::ServicesConfig const& cfg, logging::Runtime& logs, ServiceHooks hooks)
        -> std::expected<void, std::string> {
        stop();
        auto add = [&](auto const& opt, auto init_fn) -> std::expected<void, std::string> {
            if (!opt) return {};
            auto h = init_fn(*opt, logs);
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
            return {};
        };
        if (cfg.memory_watchdog) {
            auto h = init_watchdog_service(*cfg.memory_watchdog, logs, std::move(hooks.watchdog));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.sni_demux, init_sni_demux_service); !ok) return ok;
        if (cfg.acme) {
            auto h = init_acme_service(*cfg.acme, logs, std::move(hooks.acme));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.reverse_tunnel, init_reverse_tunnel_service); !ok) return ok;
        if (auto ok = add(cfg.bridge, init_bridge_service); !ok) return ok;
        if (cfg.tor) {
            auto h = init_tor_service(*cfg.tor, logs, std::move(hooks.tor));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.derp_server, init_derp_server_service); !ok) return ok;
        return {};
    }

    auto OptionalServicesRuntime::start_certificate_providers(
        std::span<config::CertificateProviderConfig const> providers,
        CertificateProviderScope const& scope,
        logging::Runtime& logs) -> std::expected<void, std::string> {
        for (auto const& cp : providers) {
            auto h = init_tailscale_certificate_provider(cp, logs, scope.find(cp.name));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        return {};
    }

    auto OptionalServicesRuntime::poll(std::uint64_t now_ms, logging::Runtime& logs) noexcept -> void {
        for (auto& svc : services_) {
            if (svc.tick && svc.state) svc.tick(svc.state.get(), now_ms, logs);
        }
    }

    auto OptionalServicesRuntime::stop() noexcept -> void {
        while (!services_.empty()) services_.pop_back();
    }
}
