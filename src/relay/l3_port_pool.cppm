// Thread-safe shared ephemeral port allocator preventing multi-worker source-port collisions.
export module relay.l3_port_pool;
import std;

export namespace relay {
    class L3PortPool {
    public:
        static constexpr std::uint16_t kBegin = 10000;
        static constexpr std::uint16_t kEnd = 59999;
        static constexpr std::uint32_t kUnowned = std::numeric_limits<std::uint32_t>::max();

    private:
        mutable std::mutex mu_;
        std::array<std::uint64_t, 1024> tcp_{};
        std::array<std::uint64_t, 1024> udp_{};
        std::array<std::uint32_t, 65536> tcp_owner_{};
        std::array<std::uint32_t, 65536> udp_owner_{};
        std::uint16_t next_tcp_ = kBegin;
        std::uint16_t next_udp_ = kBegin;

        static auto acquire_in(std::array<std::uint64_t, 1024>& bits, std::array<std::uint32_t, 65536>& owners,
                               std::uint16_t& cursor, std::optional<std::size_t> worker_id) noexcept
            -> std::optional<std::uint16_t> {
            std::uint32_t const span = static_cast<std::uint32_t>(kEnd) - kBegin + 1u;
            for (std::uint32_t i = 0; i < span; ++i) {
                std::uint16_t p = cursor;
                cursor = cursor >= kEnd ? kBegin : static_cast<std::uint16_t>(cursor + 1u);
                std::uint64_t const mask = std::uint64_t{1} << (p & 63u);
                if ((bits[p >> 6u] & mask) == 0u) {
                    bits[p >> 6u] |= mask;
                    owners[p] = (worker_id && *worker_id < kUnowned) ? static_cast<std::uint32_t>(*worker_id) : kUnowned;
                    return p;
                }
            }
            return std::nullopt;
        }
        static auto release_in(std::array<std::uint64_t, 1024>& bits, std::array<std::uint32_t, 65536>& owners,
                               std::uint16_t port) noexcept -> void {
            if (port >= kBegin && port <= kEnd) {
                bits[port >> 6u] &= ~(std::uint64_t{1} << (port & 63u));
                owners[port] = kUnowned;
            }
        }

    public:
        L3PortPool() noexcept { tcp_owner_.fill(kUnowned); udp_owner_.fill(kUnowned); }
        [[nodiscard]] auto acquire_tcp(std::optional<std::size_t> worker_id = std::nullopt) noexcept
            -> std::optional<std::uint16_t> {
            std::lock_guard lk(mu_);
            return acquire_in(tcp_, tcp_owner_, next_tcp_, worker_id);
        }
        auto release_tcp(std::uint16_t port) noexcept -> void {
            std::lock_guard lk(mu_);
            release_in(tcp_, tcp_owner_, port);
        }
        [[nodiscard]] auto acquire_udp(std::optional<std::size_t> worker_id = std::nullopt) noexcept
            -> std::optional<std::uint16_t> {
            std::lock_guard lk(mu_);
            return acquire_in(udp_, udp_owner_, next_udp_, worker_id);
        }
        auto release_udp(std::uint16_t port) noexcept -> void {
            std::lock_guard lk(mu_);
            release_in(udp_, udp_owner_, port);
        }
        [[nodiscard]] auto owner_of(std::uint8_t proto, std::uint16_t port) const noexcept
            -> std::optional<std::size_t> {
            if (port < kBegin || port > kEnd) return std::nullopt;
            std::lock_guard lk(mu_);
            std::uint64_t const mask = std::uint64_t{1} << (port & 63u);
            if (proto == 6 && (tcp_[port >> 6u] & mask) != 0u && tcp_owner_[port] != kUnowned)
                return tcp_owner_[port];
            if (proto == 17 && (udp_[port >> 6u] & mask) != 0u && udp_owner_[port] != kUnowned)
                return udp_owner_[port];
            return std::nullopt;
        }
    };
}
