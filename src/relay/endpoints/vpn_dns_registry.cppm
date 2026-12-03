// Thread-safe shared snapshot registry for live VPN-pushed DNS servers & search domains.
export module relay.endpoints.vpn_dns_registry;
import std;

export namespace relay::endpoints {
    enum class VpnDnsKind : std::uint8_t { openvpn, openconnect };

    struct VpnDnsSnapshot {
        std::vector<std::string> servers;
        std::vector<std::string> search_domains;
        std::uint64_t generation = 0;
        bool is_default = false;

        auto operator==(VpnDnsSnapshot const&) const -> bool = default;
    };

    [[nodiscard]] inline auto keyed_vpn_dns_id(VpnDnsKind kind, std::string_view tag) -> std::string {
        std::string out(kind == VpnDnsKind::openvpn ? "openvpn:" : "openconnect:");
        out.append(tag);
        return out;
    }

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
                     std::vector<std::string> search_domains = {},
                     bool is_default = false) -> std::uint64_t {
            if (endpoint_name.empty()) return 0;
            std::lock_guard lock(mutex_);
            auto const gen = next_gen_++;
            entries_.insert_or_assign(std::string(endpoint_name), VpnDnsSnapshot{
                .servers = std::move(servers),
                .search_domains = std::move(search_domains),
                .generation = gen,
                .is_default = is_default,
            });
            return gen;
        }

        auto publish_keyed(VpnDnsKind kind, std::string_view tag,
                           std::vector<std::string> servers,
                           std::vector<std::string> search_domains = {},
                           bool is_default = false) -> std::uint64_t {
            if (tag.empty()) return 0;
            return publish(keyed_vpn_dns_id(kind, tag), std::move(servers), std::move(search_domains), is_default);
        }

        auto clear_keyed(VpnDnsKind kind, std::string_view tag) -> void {
            if (tag.empty()) return;
            clear(keyed_vpn_dns_id(kind, tag));
        }

        auto clear_keyed_if_generation(VpnDnsKind kind, std::string_view tag, std::uint64_t generation) -> bool {
            if (tag.empty() || generation == 0) return false;
            return clear_if_generation(keyed_vpn_dns_id(kind, tag), generation);
        }

        [[nodiscard]] auto snapshot_keyed(VpnDnsKind kind, std::string_view tag) const -> std::optional<VpnDnsSnapshot> {
            if (tag.empty()) return std::nullopt;
            return snapshot(keyed_vpn_dns_id(kind, tag));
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

    inline auto publish_vpn_dns(VpnDnsKind kind, std::string_view tag,
                                std::vector<std::string> servers,
                                std::vector<std::string> search_domains = {},
                                bool is_default = false) -> std::uint64_t {
        return VpnDnsRegistry::global().publish_keyed(kind, tag, std::move(servers), std::move(search_domains), is_default);
    }

    inline auto clear_vpn_dns(std::string_view endpoint_name) -> void {
        VpnDnsRegistry::global().clear(endpoint_name);
    }

    inline auto clear_vpn_dns(VpnDnsKind kind, std::string_view tag) -> void {
        VpnDnsRegistry::global().clear_keyed(kind, tag);
    }

    inline auto clear_vpn_dns_if_generation(std::string_view endpoint_name, std::uint64_t generation) -> bool {
        return VpnDnsRegistry::global().clear_if_generation(endpoint_name, generation);
    }

    inline auto clear_vpn_dns_if_generation(VpnDnsKind kind, std::string_view tag, std::uint64_t generation) -> bool {
        return VpnDnsRegistry::global().clear_keyed_if_generation(kind, tag, generation);
    }

    [[nodiscard]] inline auto lookup_vpn_dns(std::string_view endpoint_name) -> std::optional<VpnDnsSnapshot> {
        return VpnDnsRegistry::global().snapshot(endpoint_name);
    }

    [[nodiscard]] inline auto lookup_vpn_dns(VpnDnsKind kind, std::string_view tag) -> std::optional<VpnDnsSnapshot> {
        return VpnDnsRegistry::global().snapshot_keyed(kind, tag);
    }

    [[nodiscard]] inline auto endpoint_dns_key(std::string_view interface_name,
                                               std::string_view server_name,
                                               std::string_view host) -> std::string {
        if (!interface_name.empty()) return std::string(interface_name);
        if (!server_name.empty()) return std::string(server_name);
        return std::string(host);
    }

    [[nodiscard]] inline auto endpoint_dns_key(VpnDnsKind kind, std::string_view tag,
                                               std::string_view interface_name,
                                               std::string_view server_name,
                                               std::string_view host) -> std::string {
        if (!tag.empty()) return keyed_vpn_dns_id(kind, tag);
        return keyed_vpn_dns_id(kind, endpoint_dns_key(interface_name, server_name, host));
    }
}
