// Thread-safe shared ephemeral port allocator preventing multi-worker source-port collisions.
export module relay.l3_port_pool;
import std;

export namespace relay {
    class L3PortPool {
    public:
        static constexpr std::uint16_t kBegin = 10000;
        static constexpr std::uint16_t kEnd = 59999;

    private:
        std::mutex mu_;
        std::array<std::uint64_t, 1024> tcp_{};
        std::array<std::uint64_t, 1024> udp_{};
        std::uint16_t next_tcp_ = kBegin;
        std::uint16_t next_udp_ = kBegin;

        static auto acquire_in(std::array<std::uint64_t, 1024>& bits, std::uint16_t& cursor) noexcept
            -> std::optional<std::uint16_t> {
            std::uint32_t const span = static_cast<std::uint32_t>(kEnd) - kBegin + 1u;
            for (std::uint32_t i = 0; i < span; ++i) {
                std::uint16_t p = cursor;
                cursor = cursor >= kEnd ? kBegin : static_cast<std::uint16_t>(cursor + 1u);
                std::uint64_t const mask = std::uint64_t{1} << (p & 63u);
                if ((bits[p >> 6u] & mask) == 0u) {
                    bits[p >> 6u] |= mask;
                    return p;
                }
            }
            return std::nullopt;
        }
        static auto release_in(std::array<std::uint64_t, 1024>& bits, std::uint16_t port) noexcept -> void {
            if (port >= kBegin && port <= kEnd) bits[port >> 6u] &= ~(std::uint64_t{1} << (port & 63u));
        }

    public:
        [[nodiscard]] auto acquire_tcp() noexcept -> std::optional<std::uint16_t> {
            std::lock_guard lk(mu_);
            return acquire_in(tcp_, next_tcp_);
        }
        auto release_tcp(std::uint16_t port) noexcept -> void {
            std::lock_guard lk(mu_);
            release_in(tcp_, port);
        }
        [[nodiscard]] auto acquire_udp() noexcept -> std::optional<std::uint16_t> {
            std::lock_guard lk(mu_);
            return acquire_in(udp_, next_udp_);
        }
        auto release_udp(std::uint16_t port) noexcept -> void {
            std::lock_guard lk(mu_);
            release_in(udp_, port);
        }
    };
}
