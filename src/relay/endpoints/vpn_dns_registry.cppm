// Thread-safe shared snapshot registry for live VPN-pushed DNS servers & search domains.
export module relay.endpoints.vpn_dns_registry;
import std;

export namespace relay::endpoints {
    struct VpnDnsSnapshot {
        std::vector<std::string> servers;
        std::vector<std::string> search_domains;
        std::uint64_t generation = 0;

        auto operator==(VpnDnsSnapshot const&) const -> bool = default;
    };

    class VpnDnsRegistry {
        mutable std::mutex mutex_;
        std::map<std::string, VpnDnsSnapshot, std::less<>> entries_;
        std::uint64_t next_gen_ = 1;

    public:
        static auto global() noexcept -> VpnDnsRegistry& {
            static VpnDnsRegistry instance;
            return instance;
        }

        auto publish(std::string_view endpoint_name,
                     std::vector<std::string> servers,
                     std::vector<std::string> search_domains = {}) -> std::uint64_t {
            if (endpoint_name.empty()) return 0;
            std::lock_guard lock(mutex_);
            auto const gen = next_gen_++;
            entries_.insert_or_assign(std::string(endpoint_name), VpnDnsSnapshot{
                .servers = std::move(servers),
                .search_domains = std::move(search_domains),
                .generation = gen,
            });
            return gen;
        }

        auto clear(std::string_view endpoint_name) -> void {
            if (endpoint_name.empty()) return;
            std::lock_guard lock(mutex_);
            if (auto it = entries_.find(endpoint_name); it != entries_.end()) {
                entries_.erase(it);
            }
        }

        auto clear_if_generation(std::string_view endpoint_name, std::uint64_t generation) -> bool {
            if (endpoint_name.empty() || generation == 0) return false;
            std::lock_guard lock(mutex_);
            auto it = entries_.find(endpoint_name);
            if (it == entries_.end() || it->second.generation != generation) return false;
            entries_.erase(it);
            return true;
        }

        [[nodiscard]] auto snapshot(std::string_view endpoint_name) const -> std::optional<VpnDnsSnapshot> {
            if (endpoint_name.empty()) return std::nullopt;
            std::lock_guard lock(mutex_);
            auto it = entries_.find(endpoint_name);
            if (it == entries_.end()) return std::nullopt;
            return it->second;
        }

        [[nodiscard]] auto list_names() const -> std::vector<std::string> {
            std::lock_guard lock(mutex_);
            std::vector<std::string> out;
            out.reserve(entries_.size());
            for (auto const& [k, _] : entries_) out.push_back(k);
            return out;
        }
    };

    inline auto publish_vpn_dns(std::string_view endpoint_name,
                                std::vector<std::string> servers,
                                std::vector<std::string> search_domains = {}) -> std::uint64_t {
        return VpnDnsRegistry::global().publish(endpoint_name, std::move(servers), std::move(search_domains));
    }

    inline auto clear_vpn_dns(std::string_view endpoint_name) -> void {
        VpnDnsRegistry::global().clear(endpoint_name);
    }

    inline auto clear_vpn_dns_if_generation(std::string_view endpoint_name, std::uint64_t generation) -> bool {
        return VpnDnsRegistry::global().clear_if_generation(endpoint_name, generation);
    }

    [[nodiscard]] inline auto lookup_vpn_dns(std::string_view endpoint_name) -> std::optional<VpnDnsSnapshot> {
        return VpnDnsRegistry::global().snapshot(endpoint_name);
    }

    [[nodiscard]] inline auto endpoint_dns_key(std::string_view interface_name,
                                               std::string_view server_name,
                                               std::string_view host) -> std::string {
        if (!interface_name.empty()) return std::string(interface_name);
        if (!server_name.empty()) return std::string(server_name);
        return std::string(host);
    }
}
