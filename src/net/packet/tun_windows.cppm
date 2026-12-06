export module packet.tun_windows;
import std;

export namespace packet {
    enum class WintunError { invalid_name, dll_missing, symbol_missing, invalid_state, unsupported };
    using WintunFailure = std::variant<WintunError, std::error_code>;

    struct WintunConfig {
        std::string name = "Nexus";
        std::string tunnel_type = "Nexus";
        std::uint32_t ring_capacity = 0x400000; // 4 MiB valid Wintun ring size
    };

    class WindowsTun {
        using RawFn = void (*)();
        void* dll_ = nullptr;
        void* adapter_ = nullptr;
        void* session_ = nullptr;
        RawFn close_adapter_ = nullptr;
        RawFn end_session_ = nullptr;
        RawFn receive_packet_ = nullptr;
        RawFn release_packet_ = nullptr;
        RawFn alloc_send_ = nullptr;
        RawFn send_packet_ = nullptr;
        void* read_event_ = nullptr;
        std::uint64_t luid_ = 0;
        std::string name_;
        WindowsTun() noexcept = default;
    public:
        ~WindowsTun();
        WindowsTun(WindowsTun const&) = delete;
        auto operator=(WindowsTun const&) -> WindowsTun& = delete;
        WindowsTun(WindowsTun&&) noexcept;
        auto operator=(WindowsTun&&) noexcept -> WindowsTun&;

        [[nodiscard]] static auto open(WintunConfig const& cfg = {})
            -> std::expected<WindowsTun, WintunFailure>;
        [[nodiscard]] auto adapter_name() const noexcept -> std::string_view;
        [[nodiscard]] auto luid() const noexcept -> std::uint64_t;
        [[nodiscard]] auto read_wait_handle() const noexcept -> void*;
        [[nodiscard]] auto wait_read(std::uint32_t timeout_ms) const noexcept -> bool;
        [[nodiscard]] auto read_packet(std::span<std::uint8_t> out)
            -> std::expected<std::optional<std::size_t>, WintunFailure>;
        [[nodiscard]] auto write_packet(std::span<std::uint8_t const> ip_packet)
            -> std::expected<void, WintunFailure>;
        auto close() noexcept -> void;
    };
}
