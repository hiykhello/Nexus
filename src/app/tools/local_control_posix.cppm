export module cli.local_control;
import std;
import cli.control_types;
import platform.unique_fd;

namespace cli::control_detail {
    auto dispatch_control_request(std::string_view wire, ControlRole role, ControlHandler handler)
        -> std::expected<std::string, std::string>;
    auto send_control_once(std::string_view path, std::uint32_t owner_uid, std::span<std::string const> tokens)
        -> std::expected<std::string, std::pair<int, std::string>>;
    auto validate_control_socket_path(std::string_view path) noexcept -> bool;
    auto control_peer_uid(int fd) noexcept -> std::optional<std::uint32_t>;
    auto fill_control_random(std::span<std::uint8_t> out) noexcept -> bool;
}

export namespace cli {
    class LocalControl {
        using Clock = std::chrono::steady_clock;
        struct Peer {
            platform::UniqueFd fd;
            Clock::time_point expiry{};
            ControlRole role = ControlRole::reader;
            std::string in, out;
            std::size_t out_offset = 0;
            bool writing = false;
        };
        platform::UniqueFd listener_;
        platform::UniqueFd directory_;
        std::string entry_;
        std::string instance_;
        ControlDiagnostics diagnostics_{};
        std::uint64_t device_ = 0;
        std::uint64_t inode_ = 0;
        std::vector<Peer> peers_;
        std::optional<std::uint32_t> reader_;
        bool active_ = false;
    public:
        LocalControl() noexcept;
        ~LocalControl();
        LocalControl(LocalControl const&) = delete;
        auto operator=(LocalControl const&) -> LocalControl& = delete;
        auto start(std::string_view path, std::optional<std::uint32_t> reader = {}) -> std::expected<void, std::string>;
        auto poll(ControlHandler handler) -> void;
        auto stop() noexcept -> void;
        [[nodiscard]] auto active() const noexcept -> bool;
        [[nodiscard]] auto listen_native_fd() const noexcept -> int;
        [[nodiscard]] auto next_poll_delay() const noexcept -> std::optional<std::chrono::milliseconds>;
        [[nodiscard]] auto instance() const noexcept -> std::string_view;
        [[nodiscard]] auto diagnostics() const noexcept -> ControlDiagnostics;
    };

    auto run_control(int argc, char** argv) -> int;
}
