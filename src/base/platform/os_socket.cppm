export module platform.os_socket;
import std;
export import platform.socket_fast_io;

export namespace platform {
    class OwnedSocket {
        std::uintptr_t handle_ = kInvalidSocketHandle;
    public:
        constexpr OwnedSocket() noexcept = default;
        constexpr explicit OwnedSocket(std::uintptr_t handle) noexcept : handle_(handle) {}
        ~OwnedSocket() { reset(); }
        OwnedSocket(OwnedSocket const&) = delete;
        auto operator=(OwnedSocket const&) -> OwnedSocket& = delete;
        OwnedSocket(OwnedSocket&& other) noexcept
            : handle_(std::exchange(other.handle_, kInvalidSocketHandle)) {}
        auto operator=(OwnedSocket&& other) noexcept -> OwnedSocket& {
            if (this != &other) {
                reset();
                handle_ = std::exchange(other.handle_, kInvalidSocketHandle);
            }
            return *this;
        }
        [[nodiscard]] auto get() const noexcept -> std::uintptr_t { return handle_; }
        [[nodiscard]] auto valid() const noexcept -> bool { return handle_ != kInvalidSocketHandle; }
        [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
        auto release() noexcept -> std::uintptr_t { return std::exchange(handle_, kInvalidSocketHandle); }
        auto reset(std::uintptr_t next = kInvalidSocketHandle) noexcept -> void {
            if (handle_ != kInvalidSocketHandle) close_unadopted_socket(handle_);
            handle_ = next;
        }
    };

    auto ensure_sockets_initialized() noexcept -> void;
    auto enable_tcp_nodelay(std::uintptr_t handle) noexcept -> void;
    [[nodiscard]] auto query_peer_endpoint(std::uintptr_t handle) noexcept -> std::optional<SocketPeer>;
    [[nodiscard]] auto query_local_endpoint(std::uintptr_t handle) noexcept -> std::optional<SocketPeer>;
    [[nodiscard]] auto resolve_socket_endpoints(std::string_view host, std::uint16_t port, bool datagram)
        -> std::vector<SocketPeer>;
    [[nodiscard]] auto open_udp_probe_socket(std::uint8_t family, bool nonblocking = false) noexcept -> OwnedSocket;
    [[nodiscard]] auto connect_udp_socket_peer(std::uintptr_t handle, SocketPeer const& dst) noexcept -> bool;
    [[nodiscard]] auto tcp_connect_timed(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms,
        SocketPeer* connected_peer = nullptr, double* connect_ms = nullptr) -> std::expected<OwnedSocket, std::string>;
    enum class SocketWaitStatus : std::uint8_t { ready, timeout, error };
    struct RecvFromResult {
        enum class Status : std::uint8_t { ok, would_block, oversized, error };
        Status status = Status::error;
        std::size_t bytes = 0;
    };

    [[nodiscard]] auto wait_socket_ready(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> bool;
    [[nodiscard]] auto wait_socket_status(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> SocketWaitStatus;
    [[nodiscard]] auto tcp_write_all_timed(std::uintptr_t handle, std::span<std::uint8_t const> data,
        std::uint32_t timeout_ms) noexcept -> bool;
    [[nodiscard]] auto tcp_read_exact_timed(std::uintptr_t handle, std::span<std::uint8_t> data,
        std::uint32_t timeout_ms) noexcept -> bool;
    [[nodiscard]] auto socket_sendto_peer(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::uint8_t const> payload) noexcept -> bool;
    [[nodiscard]] auto socket_recvfrom_bytes(std::uintptr_t handle, std::span<std::uint8_t> buf) noexcept
        -> std::ptrdiff_t;
    [[nodiscard]] auto socket_recvfrom_peer(std::uintptr_t handle, std::span<std::uint8_t> buf,
        SocketPeer* src = nullptr) noexcept -> std::ptrdiff_t;
    [[nodiscard]] auto socket_recvfrom_peer_status(std::uintptr_t handle, std::span<std::uint8_t> buf,
        SocketPeer* src = nullptr) noexcept -> RecvFromResult;
}
