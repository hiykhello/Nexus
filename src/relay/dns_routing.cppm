export module relay.dns_routing;
import std;
import functional;
import dns.corosio_query;
import dns.corosio_resolver;
export import dns.policy;

export namespace relay {
    using DnsExchangeFailureCallback = functional::copyable_function<void(
        std::string_view, std::uint16_t, std::size_t, dns::detail::ResolveError) const>;

    struct DnsServer {
        std::array<std::uint8_t,16> address{};
        bool ipv6=false;
        std::uint16_t port=0;
        bool tcp=false;
        std::string host;
        std::optional<std::size_t> resolver;
        std::shared_ptr<dns::detail::ProtectedQuery const> protection{};
        bool proxy_detour=false;
    };
    using DnsRule=policy::DnsRule;
    enum class DnsStrategy { automatic, prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    struct DnsRouting {
        std::vector<DnsServer> servers;
        std::vector<DnsRule> rules;
        std::size_t final=0;
        DnsStrategy strategy=DnsStrategy::automatic;
        bool disable_cache=false;
        bool independent_cache=false;
        bool edns=false;
        std::uint32_t optimistic_cache_seconds=0;
        std::vector<std::size_t> view_finals;
        DnsExchangeFailureCallback on_exchange_failure{};
        [[nodiscard]] auto resolver_count() const noexcept -> std::size_t { return servers.size()+view_finals.size(); }
    };

    namespace dns_failure_hook_detail {
        struct State {
            std::mutex mutex;
            void const* owner = nullptr;
            DnsExchangeFailureCallback callback{};
        };
        inline auto state() -> State& {
            static State s;
            return s;
        }
    }

    inline auto set_dns_exchange_failure_hook(void const* owner, DnsExchangeFailureCallback cb) noexcept -> void {
        try {
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (!s.owner || s.owner == owner) { s.owner = owner; s.callback = std::move(cb); }
        } catch (...) {}
    }

    inline auto clear_dns_exchange_failure_hook(void const* owner) noexcept -> void {
        try {
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (s.owner == owner) { s.owner = nullptr; s.callback = {}; }
        } catch (...) {}
    }

    inline auto notify_dns_exchange_failure(DnsRouting const* routing, std::string_view name,
        std::uint16_t qtype, std::size_t server_index, dns::detail::ResolveError error) noexcept -> void {
        using E = dns::detail::ResolveError;
        if (error == E::canceled || error == E::policy_rejected || error == E::policy_dropped ||
            error == E::no_data || error == E::name_not_found) return;
        try {
            if (routing && routing->on_exchange_failure) {
                routing->on_exchange_failure(name, qtype, server_index, error);
                return;
            }
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (s.callback) s.callback(name, qtype, server_index, error);
        } catch (...) {}
    }
}
