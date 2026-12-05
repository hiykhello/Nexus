export module relay:shadowsocks_users;
import containers.flat_hash_map;
import std;
import utility;

export namespace relay {
    struct ShadowsocksDynamicUser {
        struct StatDelta {
            std::uint64_t up_bytes = 0;
            std::uint64_t down_bytes = 0;
            std::uint64_t up_packets = 0;
            std::uint64_t down_packets = 0;
            std::uint32_t tcp_sessions = 0;
            std::uint32_t udp_sessions = 0;
        };

        std::string username;
        std::array<std::uint8_t, 32> key{};
        std::uint8_t key_len = 0;
        std::array<std::uint8_t, 16> identity_hash{};
        std::atomic<bool> enabled{true};
        std::atomic<bool> removed{false};
        std::atomic<std::uint64_t> byte_quota{0};
        std::atomic<std::uint64_t> total_up_bytes{0};
        std::atomic<std::uint64_t> total_down_bytes{0};
        std::atomic<std::uint64_t> delta_up_bytes{0};
        std::atomic<std::uint64_t> delta_down_bytes{0};
        std::atomic<std::uint64_t> delta_up_packets{0};
        std::atomic<std::uint64_t> delta_down_packets{0};
        std::atomic<std::uint32_t> tcp_sessions{0};
        std::atomic<std::uint32_t> udp_sessions{0};

        ~ShadowsocksDynamicUser() { utility::secure_zero(std::span{key}); }

        [[nodiscard]] auto key_span() const noexcept -> std::span<std::uint8_t const> {
            return std::span<std::uint8_t const>(key.data(), key_len);
        }

        [[nodiscard]] auto admits() const noexcept -> bool {
            if (removed.load(std::memory_order_acquire) || !enabled.load(std::memory_order_acquire))
                return false;
            auto q = byte_quota.load(std::memory_order_acquire);
            if (!q) return true;
            auto up = total_up_bytes.load(std::memory_order_relaxed);
            auto dn = total_down_bytes.load(std::memory_order_relaxed);
            return up < q && dn < (q - up);
        }

        static auto sat_fetch_add(std::atomic<std::uint64_t>& target, std::uint64_t delta) noexcept -> void {
            constexpr auto max_v = std::numeric_limits<std::uint64_t>::max();
            auto cur = target.load(std::memory_order_relaxed);
            while (cur < max_v) {
                auto next = (cur > max_v - delta) ? max_v : (cur + delta);
                if (target.compare_exchange_weak(cur, next, std::memory_order_relaxed)) break;
            }
        }

        auto record_bytes(bool upstream, std::uint64_t bytes) noexcept -> void {
            if (!bytes) return;
            if (upstream) {
                sat_fetch_add(total_up_bytes, bytes);
                sat_fetch_add(delta_up_bytes, bytes);
            } else {
                sat_fetch_add(total_down_bytes, bytes);
                sat_fetch_add(delta_down_bytes, bytes);
            }
        }

        auto record_datagram(bool upstream, std::uint64_t bytes) noexcept -> void {
            record_bytes(upstream, bytes);
            if (upstream) delta_up_packets.fetch_add(1, std::memory_order_relaxed);
            else delta_down_packets.fetch_add(1, std::memory_order_relaxed);
        }

        [[nodiscard]] auto consume_deltas() noexcept -> StatDelta {
            return {
                delta_up_bytes.exchange(0, std::memory_order_relaxed),
                delta_down_bytes.exchange(0, std::memory_order_relaxed),
                delta_up_packets.exchange(0, std::memory_order_relaxed),
                delta_down_packets.exchange(0, std::memory_order_relaxed),
                tcp_sessions.load(std::memory_order_relaxed),
                udp_sessions.load(std::memory_order_relaxed),
            };
        }
    };

    class ShadowsocksUserDirectory {
        using List = std::vector<std::shared_ptr<ShadowsocksDynamicUser>>;
        using Index = containers::FlatHashMap<std::string, std::size_t, containers::FlatStringHash, std::equal_to<>>;
        static auto next_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{1};
            return counter.fetch_add(1, std::memory_order_relaxed);
        }
        std::uint64_t id_{next_id()};
        mutable std::mutex mu_;
        List entries_;
        Index index_;
        mutable std::shared_ptr<List const> snap_{std::make_shared<List const>()};
        mutable bool dirty_{false};
        std::atomic<std::uint64_t> revision_{0};

    public:
        auto upsert(std::string username, std::span<std::uint8_t const> raw_key,
            std::array<std::uint8_t, 16> hash, bool enabled, std::uint64_t byte_quota,
            std::uint64_t used_up = 0, std::uint64_t used_down = 0) -> void {
            if (raw_key.size() != 16 && raw_key.size() != 32) return;
            std::lock_guard lock(mu_);
            if (auto it = index_.find(username); it != index_.end()) {
                auto& cur = entries_[it->second];
                bool same_key = cur->key_len == raw_key.size() &&
                    std::ranges::equal(cur->key_span(), raw_key);
                if (same_key) {
                    cur->enabled.store(enabled, std::memory_order_release);
                    cur->byte_quota.store(byte_quota, std::memory_order_release);
                    cur->removed.store(false, std::memory_order_release);
                    revision_.fetch_add(1, std::memory_order_release);
                    return;
                }
                used_up = cur->total_up_bytes.load(std::memory_order_relaxed);
                used_down = cur->total_down_bytes.load(std::memory_order_relaxed);
                auto entry = std::make_shared<ShadowsocksDynamicUser>();
                entry->username = std::move(username);
                entry->key_len = static_cast<std::uint8_t>(raw_key.size());
                std::ranges::copy(raw_key, entry->key.begin());
                entry->identity_hash = hash;
                entry->enabled.store(enabled, std::memory_order_release);
                entry->byte_quota.store(byte_quota, std::memory_order_release);
                entry->total_up_bytes.store(used_up, std::memory_order_relaxed);
                entry->total_down_bytes.store(used_down, std::memory_order_relaxed);
                cur->removed.store(true, std::memory_order_release);
                cur = std::move(entry);
                dirty_ = true;
                revision_.fetch_add(1, std::memory_order_release);
                return;
            }
            auto entry = std::make_shared<ShadowsocksDynamicUser>();
            entry->username = std::move(username);
            entry->key_len = static_cast<std::uint8_t>(raw_key.size());
            std::ranges::copy(raw_key, entry->key.begin());
            entry->identity_hash = hash;
            entry->enabled.store(enabled, std::memory_order_release);
            entry->byte_quota.store(byte_quota, std::memory_order_release);
            entry->total_up_bytes.store(used_up, std::memory_order_relaxed);
            entry->total_down_bytes.store(used_down, std::memory_order_relaxed);
            std::size_t new_idx = entries_.size();
            entries_.push_back(std::move(entry));
            try {
                index_.emplace(entries_.back()->username, new_idx);
            } catch (...) {
                entries_.pop_back();
                throw;
            }
            dirty_ = true;
            revision_.fetch_add(1, std::memory_order_release);
        }

        auto remove(std::string_view username) -> bool {
            std::lock_guard lock(mu_);
            auto idx_it = index_.find(username);
            if (idx_it == index_.end()) return false;
            std::size_t idx = idx_it->second;
            entries_[idx]->removed.store(true, std::memory_order_release);
            std::size_t last = entries_.size() - 1;
            if (idx != last) {
                if (auto last_it = index_.find(entries_[last]->username); last_it != index_.end()) {
                    last_it->second = idx;
                }
                entries_[idx] = std::move(entries_[last]);
            }
            entries_.pop_back();
            index_.erase(idx_it);
            dirty_ = true;
            revision_.fetch_add(1, std::memory_order_release);
            return true;
        }

        [[nodiscard]] auto snapshot() const -> std::shared_ptr<List const> {
            std::lock_guard lock(mu_);
            if (dirty_) {
                snap_ = std::make_shared<List const>(entries_);
                dirty_ = false;
            }
            return snap_;
        }

        [[nodiscard]] auto id() const noexcept -> std::uint64_t { return id_; }
        [[nodiscard]] auto revision() const noexcept -> std::uint64_t {
            return revision_.load(std::memory_order_acquire);
        }

        template<class Fn>
        auto drain_stats(Fn&& fn) const -> void {
            auto current = snapshot();
            for (auto const& e : *current) fn(e->username, e->consume_deltas());
        }
    };
}
