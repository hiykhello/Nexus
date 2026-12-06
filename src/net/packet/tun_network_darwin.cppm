export module packet.tun_network_darwin;
export import packet.tun_network_plan;
import std;

export namespace packet {
    [[nodiscard]] inline auto plan_darwin_tun_network(TunRoutePlanInput const& input,
        std::string_view ifname = {}) -> std::expected<TunRoutePlan, std::string> {
        if (!ifname.empty()) {
            if (ifname.size() > 15 || !ifname.starts_with("utun") || ifname.size() == 4)
                return std::unexpected("Darwin TUN requires utun<N> interface name or empty");
            auto digits = ifname.substr(4);
            unsigned unit = 0;
            auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), unit);
            if (ec != std::errc{} || end != digits.data() + digits.size())
                return std::unexpected("Darwin TUN requires numeric utun<N> suffix");
        }
        return plan_cross_platform_tun_routes(input);
    }

    class DarwinTunNetwork {
        friend struct DarwinTunNetworkHelper;
        struct GatewayRecord {
            alignas(8) std::array<std::uint8_t, 128> storage{};
            std::size_t len = 0;
            int flags = 0;
            unsigned int ifindex = 0;
            bool valid = false;
        };
        struct RouteRecord {
            TunCidr dst;
            GatewayRecord gw;
            bool is_capture = false;
        };
        std::string ifname_;
        unsigned int ifindex_ = 0;
        std::vector<TunCidr> installed_v4_;
        std::vector<TunCidr> installed_v6_;
        std::vector<RouteRecord> installed_routes_;
        bool has_saved_mtu_ = false;
        bool has_saved_flags_ = false;
        bool active_ = false;
        bool final_dropped_ = false;
        bool leak_observed_ = false;
        int saved_mtu_ = 0;
        short saved_flags_ = 0;
        auto shutdown(bool final_destroy) noexcept -> void;
    public:
        DarwinTunNetwork();
        ~DarwinTunNetwork();
        DarwinTunNetwork(DarwinTunNetwork&&) noexcept;
        auto operator=(DarwinTunNetwork&&) noexcept -> DarwinTunNetwork&;
        DarwinTunNetwork(DarwinTunNetwork const&) = delete;
        auto operator=(DarwinTunNetwork const&) -> DarwinTunNetwork& = delete;

        [[nodiscard]] auto start(std::string_view ifname, TunRoutePlan const& plan)
            -> std::expected<void, std::error_code>;
        auto stop() noexcept -> void;
        [[nodiscard]] auto close_final() noexcept -> bool;
        [[nodiscard]] auto active() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        [[nodiscard]] auto active_excludes() const -> std::vector<TunCidr>;
    };
    [[nodiscard]] auto has_darwin_physical_underlay_route(std::uint8_t family,
        std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool>;
}
