export module packet.tun_network_windows;
export import packet.tun_network_plan;
import std;

export namespace packet {
    [[nodiscard]] inline auto plan_windows_tun_network(TunRoutePlanInput const& input)
        -> std::expected<TunRoutePlan, std::string> {
        return plan_cross_platform_tun_routes(input);
    }

    class WindowsTunNetwork {
        friend struct WindowsTunNetworkHelper;
        using RawFn = void (*)();
        struct RawUnicastRow {
            alignas(16) std::array<std::uint8_t, 128> bytes{};
        };
        struct ForwardRecord {
            alignas(16) std::array<std::uint8_t, 192> row{};
            bool is_capture = false;
        };
        struct SavedIfaceState {
            alignas(16) std::array<std::uint8_t, 256> row{};
            bool valid = false;
        };
        void* iphlp_ = nullptr;
        std::vector<RawUnicastRow> addresses_;
        std::vector<ForwardRecord> routes_;
        std::array<SavedIfaceState, 2> saved_iface_{};
        RawFn init_if_ = nullptr;
        RawFn get_if_ = nullptr;
        RawFn set_if_ = nullptr;
        RawFn del_unicast_ = nullptr;
        RawFn del_forward_ = nullptr;
        std::uint64_t adapter_luid_ = 0;
        bool active_ = false;
        bool registered_luid_ = false;
        bool final_dropped_ = false;
        bool leak_observed_ = false;
        auto shutdown(bool final_destroy = false) noexcept -> void;
    public:
        WindowsTunNetwork();
        ~WindowsTunNetwork();
        WindowsTunNetwork(WindowsTunNetwork&&) noexcept;
        auto operator=(WindowsTunNetwork&&) noexcept -> WindowsTunNetwork&;
        WindowsTunNetwork(WindowsTunNetwork const&) = delete;
        auto operator=(WindowsTunNetwork const&) -> WindowsTunNetwork& = delete;

        [[nodiscard]] auto start(std::uint64_t adapter_luid, TunRoutePlan const& plan)
            -> std::expected<void, std::error_code>;
        auto stop() noexcept -> void;
        [[nodiscard]] auto close_final() noexcept -> bool;
        [[nodiscard]] auto active() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        [[nodiscard]] auto active_excludes() const -> std::vector<TunCidr>;
    };
    [[nodiscard]] auto has_windows_physical_underlay_route(std::uint8_t family,
        std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool>;
}
