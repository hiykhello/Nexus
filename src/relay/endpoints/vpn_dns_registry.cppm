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
        std::uint64_t config_generation = 0;

        auto operator==(VpnDnsSnapshot const&) const -> bool = default;
    };

    [[nodiscard]] inline auto keyed_vpn_dns_id(VpnDnsKind kind, std::string_view tag) -> std::string {
        std::string out(kind == VpnDnsKind::openvpn ? "openvpn:" : "openconnect:");
        out.append(tag);
        return out;
    }

    namespace vpn_dns_gen_detail {
        inline auto current() noexcept -> std::uint64_t& {
            thread_local std::uint64_t value = 0;
            return value;
        }
        inline auto has_nonempty_search(std::span<std::string const> domains) noexcept -> bool {
            for (auto const& raw : domains) {
                std::string_view v = raw;
                while (v.ends_with('.')) v.remove_suffix(1);
                if (!v.empty()) return true;
            }
            return false;
        }
    }

    [[nodiscard]] inline auto current_vpn_dns_config_generation() noexcept -> std::uint64_t {
        return vpn_dns_gen_detail::current();
    }

    class ScopedVpnDnsConfigGeneration {
        std::uint64_t prev_;
    public:
        explicit ScopedVpnDnsConfigGeneration(std::uint64_t generation) noexcept
            : prev_(vpn_dns_gen_detail::current()) {
            vpn_dns_gen_detail::current() = generation;
        }
        ~ScopedVpnDnsConfigGeneration() { vpn_dns_gen_detail::current() = prev_; }
        ScopedVpnDnsConfigGeneration(ScopedVpnDnsConfigGeneration const&) = delete;
        auto operator=(ScopedVpnDnsConfigGeneration const&) -> ScopedVpnDnsConfigGeneration& = delete;
    };

    class VpnDnsRegistry {
        struct Key {
            VpnDnsKind kind = VpnDnsKind::openvpn;
            std::string tag;
            std::uint64_t config_generation = 0;
            auto operator<=>(Key const&) const = default;
        };
        static constexpr std::size_t max_publishers_per_key = 64;

        mutable std::mutex mutex_;
        std::map<Key, std::vector<VpnDnsSnapshot>> keyed_entries_;
        // TEMPORARY (drop on pass-a + pass-b2 merge per #419/#423)
        std::map<std::string, std::vector<VpnDnsSnapshot>, std::less<>> temp_unkeyed_entries_;
        std::uint64_t next_gen_ = 1;
        std::atomic<std::uint64_t> revision_{1};

        static auto parse_prefixed_key(std::string_view name) noexcept
            -> std::optional<std::pair<VpnDnsKind, std::string_view>> {
            if (name.starts_with("openvpn:") && name.size() > 8)
                return std::pair{VpnDnsKind::openvpn, name.substr(8)};
            if (name.starts_with("openconnect:") && name.size() > 12)
                return std::pair{VpnDnsKind::openconnect, name.substr(12)};
            return std::nullopt;
        }

        auto push_snapshot(std::vector<VpnDnsSnapshot>& bucket, VpnDnsSnapshot snap) -> void {
            if (bucket.size() >= max_publishers_per_key) bucket.erase(bucket.begin());
            bucket.push_back(std::move(snap));
            revision_.fetch_add(1, std::memory_order_release);
        }

    public:
        static auto global() noexcept -> VpnDnsRegistry& {
            static VpnDnsRegistry instance;
            return instance;
        }

        [[nodiscard]] auto revision() const noexcept -> std::uint64_t {
            return revision_.load(std::memory_order_acquire);
        }

        auto publish_keyed(VpnDnsKind kind, std::string_view tag,
                           std::vector<std::string> servers,
                           std::vector<std::string> search_domains = {},
                           bool is_default = false,
                           std::uint64_t config_generation = 0) -> std::uint64_t {
            if (tag.empty()) return 0;
            bool const effective_default = is_default || !vpn_dns_gen_detail::has_nonempty_search(search_domains);
            std::lock_guard lock(mutex_);
            auto const gen = next_gen_++;
            Key key{kind, std::string(tag), config_generation};
            push_snapshot(keyed_entries_[std::move(key)], VpnDnsSnapshot{
                .servers = std::move(servers),
                .search_domains = std::move(search_domains),
                .generation = gen,
                .is_default = effective_default,
                .config_generation = config_generation,
            });
            return gen;
        }

        auto clear_keyed(VpnDnsKind kind, std::string_view tag, std::uint64_t config_generation = 0) -> void {
            if (tag.empty()) return;
            std::lock_guard lock(mutex_);
            Key key{kind, std::string(tag), config_generation};
            if (keyed_entries_.erase(key) > 0) revision_.fetch_add(1, std::memory_order_release);
        }

        auto clear_keyed_if_generation(VpnDnsKind kind, std::string_view tag,
                                       std::uint64_t generation, std::uint64_t config_generation = 0) -> bool {
            if (tag.empty() || generation == 0) return false;
            std::lock_guard lock(mutex_);
            Key key{kind, std::string(tag), config_generation};
            auto it = keyed_entries_.find(key);
            if (it == keyed_entries_.end()) return false;
            auto& bucket = it->second;
            auto pos = std::ranges::find(bucket, generation, &VpnDnsSnapshot::generation);
            if (pos == bucket.end()) return false;
            bucket.erase(pos);
            if (bucket.empty()) keyed_entries_.erase(it);
            revision_.fetch_add(1, std::memory_order_release);
            return true;
        }

        [[nodiscard]] auto snapshot_keyed(VpnDnsKind kind, std::string_view tag,
                                          std::uint64_t config_generation = 0) const -> std::optional<VpnDnsSnapshot> {
            if (tag.empty()) return std::nullopt;
            std::lock_guard lock(mutex_);
            Key key{kind, std::string(tag), config_generation};
            auto it = keyed_entries_.find(key);
            if (it == keyed_entries_.end() || it->second.empty()) return std::nullopt;
            return it->second.back();
        }

        auto clear_config_generation(std::uint64_t config_generation) -> void {
            std::lock_guard lock(mutex_);
            bool removed = false;
            for (auto it = keyed_entries_.begin(); it != keyed_entries_.end();) {
                if (it->first.config_generation == config_generation) {
                    it = keyed_entries_.erase(it);
                    removed = true;
                } else {
                    ++it;
                }
            }
            if (removed) revision_.fetch_add(1, std::memory_order_release);
        }

        // TEMPORARY unkeyed shims (drop on pass-a + pass-b2 merge per #419/#423)
        auto publish(std::string_view endpoint_name,
                     std::vector<std::string> servers,
                     std::vector<std::string> search_domains = {},
                     bool is_default = false) -> std::uint64_t {
            if (endpoint_name.empty()) return 0;
            if (auto parsed = parse_prefixed_key(endpoint_name))
                return publish_keyed(parsed->first, parsed->second, std::move(servers), std::move(search_domains), is_default, 0);
            bool const effective_default = is_default || !vpn_dns_gen_detail::has_nonempty_search(search_domains);
            std::lock_guard lock(mutex_);
            auto const gen = next_gen_++;
            push_snapshot(temp_unkeyed_entries_[std::string(endpoint_name)], VpnDnsSnapshot{
                .servers = std::move(servers),
                .search_domains = std::move(search_domains),
                .generation = gen,
                .is_default = effective_default,
                .config_generation = 0,
            });
            return gen;
        }

        auto clear(std::string_view endpoint_name) -> void {
            if (endpoint_name.empty()) return;
            if (auto parsed = parse_prefixed_key(endpoint_name)) {
                clear_keyed(parsed->first, parsed->second, 0);
                return;
            }
            std::lock_guard lock(mutex_);
            if (auto it = temp_unkeyed_entries_.find(endpoint_name); it != temp_unkeyed_entries_.end()) {
                temp_unkeyed_entries_.erase(it);
                revision_.fetch_add(1, std::memory_order_release);
            }
        }

        auto clear_if_generation(std::string_view endpoint_name, std::uint64_t generation) -> bool {
            if (endpoint_name.empty() || generation == 0) return false;
            if (auto parsed = parse_prefixed_key(endpoint_name))
                return clear_keyed_if_generation(parsed->first, parsed->second, generation, 0);
            std::lock_guard lock(mutex_);
            auto it = temp_unkeyed_entries_.find(endpoint_name);
            if (it == temp_unkeyed_entries_.end()) return false;
            auto& bucket = it->second;
            auto pos = std::ranges::find(bucket, generation, &VpnDnsSnapshot::generation);
            if (pos == bucket.end()) return false;
            bucket.erase(pos);
            if (bucket.empty()) temp_unkeyed_entries_.erase(it);
            revision_.fetch_add(1, std::memory_order_release);
            return true;
        }

        [[nodiscard]] auto snapshot(std::string_view endpoint_name) const -> std::optional<VpnDnsSnapshot> {
            if (endpoint_name.empty()) return std::nullopt;
            if (auto parsed = parse_prefixed_key(endpoint_name))
                return snapshot_keyed(parsed->first, parsed->second, 0);
            std::lock_guard lock(mutex_);
            auto it = temp_unkeyed_entries_.find(endpoint_name);
            if (it == temp_unkeyed_entries_.end() || it->second.empty()) return std::nullopt;
            return it->second.back();
        }
    };

    inline auto publish_vpn_dns(VpnDnsKind kind, std::string_view tag,
                                std::vector<std::string> servers,
                                std::vector<std::string> search_domains = {},
                                bool is_default = false,
                                std::uint64_t config_generation = 0) -> std::uint64_t {
        return VpnDnsRegistry::global().publish_keyed(
            kind, tag, std::move(servers), std::move(search_domains), is_default, config_generation);
    }

    inline auto clear_vpn_dns(VpnDnsKind kind, std::string_view tag, std::uint64_t config_generation = 0) -> void {
        VpnDnsRegistry::global().clear_keyed(kind, tag, config_generation);
    }

    inline auto clear_vpn_dns_if_generation(VpnDnsKind kind, std::string_view tag,
                                            std::uint64_t generation, std::uint64_t config_generation = 0) -> bool {
        return VpnDnsRegistry::global().clear_keyed_if_generation(kind, tag, generation, config_generation);
    }

    [[nodiscard]] inline auto lookup_vpn_dns(VpnDnsKind kind, std::string_view tag,
                                             std::uint64_t config_generation = 0) -> std::optional<VpnDnsSnapshot> {
        return VpnDnsRegistry::global().snapshot_keyed(kind, tag, config_generation);
    }

    inline auto clear_vpn_dns_config_generation(std::uint64_t config_generation) -> void {
        VpnDnsRegistry::global().clear_config_generation(config_generation);
    }

    [[nodiscard]] inline auto vpn_dns_registry_revision() noexcept -> std::uint64_t {
        return VpnDnsRegistry::global().revision();
    }

    // TEMPORARY unkeyed wrappers (drop on pass-a + pass-b2 merge per #419/#423)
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

    [[nodiscard]] inline auto endpoint_dns_key(VpnDnsKind kind, std::string_view tag,
                                               std::string_view interface_name,
                                               std::string_view server_name,
                                               std::string_view host) -> std::string {
        if (!tag.empty()) return keyed_vpn_dns_id(kind, tag);
        return keyed_vpn_dns_id(kind, endpoint_dns_key(interface_name, server_name, host));
    }
}
