// Native UDP listener state and its per-configuration registry.
export module ss_udp.listener_state;
import std;
import crypto;
import platform.socket_options;
import rules;
import shadowsocks.key;
import shadowsocks.udp_dispatch;

export namespace shadowsocks::detail {
    // Retain this owner across listener replacements. All access is serialized;
    // the owner must outlive every listener and its asynchronous completions.
    class UdpListenerState {
        friend class UdpListenerRegistry;
        std::vector<std::uint8_t> key_;
        CipherMethod method_;
        UdpDispatcher dispatcher_;
        std::size_t session_limit_;
        bool attached_ = false;
        template<class Policy>
        UdpListenerState(std::span<std::uint8_t const> key, Policy policy,
                         std::size_t sessions = 64, std::size_t targets = 64, std::size_t pending = 64,
                         platform::SocketBinding const* binding = nullptr, UdpListenerReplay replay = {})
            : key_(key.begin(), key.end()),
              method_(replay.sessions ? replay.sessions->method() : CipherMethod::aes),
              dispatcher_(std::move(policy), sessions, targets, pending, 4 * 1024 * 1024, binding, std::move(replay)),
              session_limit_(sessions) {}
    public:
        ~UdpListenerState() { if (attached_) std::terminate(); crypto::cleanse(key_); }
        UdpListenerState(UdpListenerState const&) = delete;
        auto operator=(UdpListenerState const&) -> UdpListenerState& = delete;
        [[nodiscard]] auto dispatcher() noexcept -> UdpDispatcher& { return dispatcher_; }
        [[nodiscard]] auto key() const noexcept -> std::span<std::uint8_t const> { return key_; }
        [[nodiscard]] auto session_limit() const noexcept -> std::size_t { return session_limit_; }
        [[nodiscard]] auto attached() const noexcept -> bool { return attached_; }
        auto set_attached(bool value) noexcept -> void { attached_ = value; }
    };

    enum class UdpRegistryError { invalid_key, duplicate_key, full };

    // A service must use one registry for all UDP listeners. States cannot be
    // removed while the registry lives: replay protection survives replacement.
    // This does not coordinate separate registries or processes.
    class UdpListenerRegistry {
        static constexpr std::size_t kEmpty = std::numeric_limits<std::size_t>::max();
        std::vector<std::unique_ptr<UdpListenerState>> states_;
        std::vector<std::size_t> buckets_;
        std::array<std::uint8_t, 16> hash_key_{};
        std::size_t capacity_;

        [[nodiscard]] static auto siphash_key(
            std::array<std::uint8_t, 16> const& hkey,
            std::span<std::uint8_t const> key, CipherMethod method) noexcept -> std::size_t {
            auto load64 = [](std::uint8_t const* p) noexcept -> std::uint64_t {
                std::uint64_t v = 0; std::memcpy(&v, p, 8); return v;
            };
            auto k0 = load64(hkey.data()), k1 = load64(hkey.data() + 8);
            auto v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL;
            auto v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
            auto round = [&] noexcept {
                v0 += v1; v1 = std::rotl(v1, 13); v1 ^= v0; v0 = std::rotl(v0, 32);
                v2 += v3; v3 = std::rotl(v3, 16); v3 ^= v2;
                v0 += v3; v3 = std::rotl(v3, 21); v3 ^= v0;
                v2 += v1; v1 = std::rotl(v1, 17); v1 ^= v2; v2 = std::rotl(v2, 32);
            };
            auto mix = [&](std::uint64_t m) noexcept {
                v3 ^= m; round(); round(); v0 ^= m;
            };
            mix(static_cast<std::uint64_t>(method));
            std::size_t off = 0;
            for (; off + 8 <= key.size(); off += 8) mix(load64(key.data() + off));
            std::uint64_t tail = static_cast<std::uint64_t>(key.size() & 0xffU) << 56;
            for (std::size_t rem = key.size() - off, i = 0; i < rem; ++i)
                tail |= static_cast<std::uint64_t>(key[off + i]) << (i * 8);
            mix(tail);
            v2 ^= 0xff; round(); round(); round(); round();
            return static_cast<std::size_t>(v0 ^ v1 ^ v2 ^ v3);
        }

        auto insert_bucket(std::vector<std::size_t>& buckets, std::size_t idx) const noexcept -> void {
            auto mask = buckets.size() - 1;
            auto pos = siphash_key(hash_key_, states_[idx]->key_, states_[idx]->method_) & mask;
            while (buckets[pos] != kEmpty) pos = (pos + 1) & mask;
            buckets[pos] = idx;
        }
        auto init_hash_key() noexcept -> void {
            if (!crypto::random_bytes(hash_key_)) {
                auto mix64 = [](std::uint64_t x) noexcept {
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                    return x ^ (x >> 31);
                };
                auto t = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                std::uint64_t k[2]{mix64(t ^ reinterpret_cast<std::uintptr_t>(this)), mix64(t ^ 0x9e3779b97f4a7c15ull)};
                std::memcpy(hash_key_.data(), k, 16);
            }
        }
    public:
        explicit UdpListenerRegistry(std::size_t capacity) : capacity_(capacity) {
            init_hash_key();
        }
        ~UdpListenerRegistry() { crypto::cleanse(hash_key_); }
        UdpListenerRegistry(UdpListenerRegistry const&) = delete;
        auto operator=(UdpListenerRegistry const&) -> UdpListenerRegistry& = delete;
        // All access is serialized. The returned pointer stays owned by this registry.
        [[nodiscard]] auto find(std::span<std::uint8_t const> key, CipherMethod method = CipherMethod::aes) const noexcept -> UdpListenerState* {
            if (buckets_.empty()) return nullptr;
            auto mask = buckets_.size() - 1;
            for (auto pos = siphash_key(hash_key_, key, method) & mask; buckets_[pos] != kEmpty; pos = (pos + 1) & mask) {
                auto const& state = states_[buckets_[pos]];
                if (state->method_ == method && crypto::constant_time_equal(key, state->key_)) return state.get();
            }
            return nullptr;
        }
        template<class Policy> requires (std::same_as<Policy, rules::Matcher> || std::same_as<Policy, rules::RouteProgram>)
        [[nodiscard]] auto reconfigure(UdpListenerState& state, Policy policy) noexcept -> bool {
            if (find(state.key_, state.method_) != &state || state.attached_)
                return false;
            return state.dispatcher_.replace_policy(std::move(policy));
        }
        template<class Policy> requires (std::same_as<Policy, rules::Matcher> || std::same_as<Policy, rules::RouteProgram>)
        [[nodiscard]] auto add(std::span<std::uint8_t const> key, Policy policy,
                               std::size_t sessions = 64, std::size_t targets = 64, std::size_t pending = 64,
                               platform::SocketBinding const* binding = nullptr, UdpListenerReplay replay = {})
            -> std::expected<UdpListenerState*, UdpRegistryError> {
            auto method = replay.sessions ? replay.sessions->method() : CipherMethod::aes;
            if (key.size() != 32 && (key.size() != 16 || method != CipherMethod::aes))
                return std::unexpected(UdpRegistryError::invalid_key);
            if (find(key, method)) return std::unexpected(UdpRegistryError::duplicate_key);
            if (capacity_ > 0 && states_.size() >= capacity_) return std::unexpected(UdpRegistryError::full);
            if (buckets_.empty() || (states_.size() + 1) * 4 >= buckets_.size() * 3) {
                std::size_t next_cap = buckets_.empty() ? 16 : buckets_.size() * 2;
                std::vector<std::size_t> next_buckets(next_cap, kEmpty);
                for (std::size_t i = 0; i < states_.size(); ++i) insert_bucket(next_buckets, i);
                buckets_.swap(next_buckets);
            }
            auto state = std::unique_ptr<UdpListenerState>(
                new UdpListenerState(key, std::move(policy), sessions, targets, pending, binding, std::move(replay)));
            auto result = state.get();
            states_.push_back(std::move(state));
            insert_bucket(buckets_, states_.size() - 1);
            return result;
        }
    };
}
