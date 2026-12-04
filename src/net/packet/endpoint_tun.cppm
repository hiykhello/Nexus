// Cross-platform OS TUN abstraction and route planner for top-level L3 endpoints.
export module packet.endpoint_tun;
import std;
import platform.ip_address;
export import packet.tun_network_plan;

export namespace packet {
    struct EndpointTunConfig {
        std::string interface_name;
        std::uint16_t mtu = 1400;
        std::vector<std::string> addresses;
        std::vector<std::string> include_routes;
        std::vector<std::string> exclude_routes;
        std::vector<std::string> optional_exclude_routes;
        std::vector<std::string> lan_bypass_routes;
        bool auto_route = false;
        bool exclude_private = false;
        auto operator==(EndpointTunConfig const&) const -> bool = default;
    };

    enum class EndpointTunWaitResult { readable, woken, timeout, error };

    struct EndpointTunPort {
        virtual ~EndpointTunPort() = default;
        [[nodiscard]] virtual auto read_packet(std::span<std::uint8_t> out)
            -> std::expected<std::optional<std::size_t>, std::error_code> = 0;
        [[nodiscard]] virtual auto write_packet(std::span<std::uint8_t const> ip_packet)
            -> std::expected<void, std::error_code> = 0;
        [[nodiscard]] virtual auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult = 0;
        virtual auto wake() noexcept -> void = 0;
        [[nodiscard]] virtual auto reconfigure(EndpointTunConfig const& cfg) -> std::expected<void, std::string> = 0;
        [[nodiscard]] virtual auto native_fd() const noexcept -> int = 0;
        [[nodiscard]] virtual auto device_name() const noexcept -> std::string_view = 0;
        [[nodiscard]] virtual auto applied_config() const noexcept -> EndpointTunConfig const& = 0;
        [[nodiscard]] virtual auto healthy() const noexcept -> bool = 0;
        [[nodiscard]] virtual auto drained() const noexcept -> bool { return true; }
        [[nodiscard]] virtual auto needs_reconfigure_when_unchanged() const noexcept -> bool { return false; }
        [[nodiscard]] virtual auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return std::nullopt; }
        virtual auto close() noexcept -> void = 0;
    };

    [[nodiscard]] auto valid_endpoint_tun_name(std::string_view name) noexcept -> bool;
    [[nodiscard]] auto build_endpoint_tun_route_plan(EndpointTunConfig const& cfg)
        -> std::expected<TunRoutePlan, std::string>;
    [[nodiscard]] auto has_physical_underlay_route(std::uint8_t family,
        std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool>;

    class EndpointSystemTunDevice final : public EndpointTunPort {
    public:
        struct Backend {
            virtual ~Backend() = default;
            virtual auto read_packet(std::span<std::uint8_t>)
                -> std::expected<std::optional<std::size_t>, std::error_code> = 0;
            virtual auto write_packet(std::span<std::uint8_t const>) -> std::expected<void, std::error_code> = 0;
            virtual auto wait_readable(std::chrono::milliseconds) -> EndpointTunWaitResult = 0;
            virtual auto wake() noexcept -> void = 0;
            virtual auto reconfigure(EndpointTunConfig const&, TunRoutePlan const&)
                -> std::expected<void, std::string> = 0;
            virtual auto native_fd() const noexcept -> int = 0;
            virtual auto device_name() const noexcept -> std::string_view = 0;
            virtual auto healthy() const noexcept -> bool = 0;
            virtual auto drained() const noexcept -> bool { return true; }
            virtual auto needs_reconfigure_when_unchanged() const noexcept -> bool { return false; }
            virtual auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return std::nullopt; }
            virtual auto close() noexcept -> void = 0;
        };

    private:
        std::unique_ptr<Backend> backend_;
        EndpointTunConfig config_;
        bool config_valid_ = true;

        EndpointSystemTunDevice(std::unique_ptr<Backend> backend, EndpointTunConfig cfg) noexcept
            : backend_(std::move(backend)), config_(std::move(cfg)) {}

    public:
        ~EndpointSystemTunDevice() override { close(); }
        EndpointSystemTunDevice(EndpointSystemTunDevice const&) = delete;
        auto operator=(EndpointSystemTunDevice const&) -> EndpointSystemTunDevice& = delete;

        [[nodiscard]] static auto open(EndpointTunConfig const& cfg, bool* cleanup_drained_out = nullptr)
            -> std::expected<std::unique_ptr<EndpointTunPort>, std::string>;

        [[nodiscard]] auto read_packet(std::span<std::uint8_t> out)
            -> std::expected<std::optional<std::size_t>, std::error_code> override {
            return backend_ ? backend_->read_packet(out)
                            : std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        }
        [[nodiscard]] auto write_packet(std::span<std::uint8_t const> ip_packet)
            -> std::expected<void, std::error_code> override {
            return backend_ ? backend_->write_packet(ip_packet)
                            : std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        }
        [[nodiscard]] auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult override {
            return backend_ ? backend_->wait_readable(timeout) : EndpointTunWaitResult::error;
        }
        auto wake() noexcept -> void override { if (backend_) backend_->wake(); }
        [[nodiscard]] auto reconfigure(EndpointTunConfig const& cfg) -> std::expected<void, std::string> override;
        [[nodiscard]] auto native_fd() const noexcept -> int override { return backend_ ? backend_->native_fd() : -1; }
        [[nodiscard]] auto device_name() const noexcept -> std::string_view override {
            return backend_ ? backend_->device_name() : std::string_view{};
        }
        [[nodiscard]] auto applied_config() const noexcept -> EndpointTunConfig const& override { return config_; }
        [[nodiscard]] auto healthy() const noexcept -> bool override { return backend_ && backend_->healthy(); }
        [[nodiscard]] auto drained() const noexcept -> bool override { return !backend_ || backend_->drained(); }
        [[nodiscard]] auto needs_reconfigure_when_unchanged() const noexcept -> bool override { return backend_ && backend_->needs_reconfigure_when_unchanged(); }
        [[nodiscard]] auto active_excludes() const -> std::optional<std::vector<TunCidr>> override { return backend_ ? backend_->active_excludes() : std::nullopt; }
        auto close() noexcept -> void override { if (backend_) backend_->close(); }
    };

    namespace endpoint_tun_detail {
        using OpenBackendFn = std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string>(*)(
            EndpointTunConfig const&, TunRoutePlan const&, bool*);
        using PortOverrideFn = std::expected<std::unique_ptr<EndpointTunPort>, std::string>(*)(EndpointTunConfig const&);

        [[nodiscard]] auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan,
                                               bool* cleanup_drained_out = nullptr)
            -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string>;

        class ScopedTestPortFactory {
            PortOverrideFn prev_ = nullptr;
        public:
            explicit ScopedTestPortFactory(PortOverrideFn fn) noexcept;
            ~ScopedTestPortFactory();
            ScopedTestPortFactory(ScopedTestPortFactory const&) = delete;
            auto operator=(ScopedTestPortFactory const&) -> ScopedTestPortFactory& = delete;
        };
    }
}
