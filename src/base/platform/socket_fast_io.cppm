export module platform.socket_fast_io;
import std;
export import platform.socket_options;

export namespace platform {
    enum class FastIoStatus : std::uint8_t { ok, eof, would_block, error, unsupported };

    struct FastIoResult {
        FastIoStatus status = FastIoStatus::would_block;
        std::size_t bytes = 0;
        std::error_code error{};
    };

    struct OriginalDestination {
        bool ipv6 = false;
        std::array<std::uint8_t, 16> address{};
        std::uint32_t scope_id = 0;
        std::uint16_t port = 0;
    };

    struct SocketPeer {
        std::uint8_t family = 0;
        std::array<std::uint8_t, 16> address{};
        std::uint16_t port = 0;
        std::uint32_t scope_id = 0;
    };

    struct FastDatagramResult {
        FastIoStatus status = FastIoStatus::would_block;
        SocketPeer source{};
        std::size_t bytes = 0;
        bool truncated = false;
        std::error_code error{};
    };

    // Optimistic non-blocking recv (MSG_DONTWAIT on POSIX; returns would_block on Windows IOCP).
    [[nodiscard]] auto try_recv_nonblock(std::uintptr_t handle, std::span<std::byte> buf) noexcept -> FastIoResult;

    // Optimistic non-blocking send (MSG_DONTWAIT | MSG_NOSIGNAL on POSIX; returns would_block on Windows IOCP).
    [[nodiscard]] auto try_send_nonblock(std::uintptr_t handle, std::span<std::byte const> buf) noexcept -> FastIoResult;

    // Optimistic non-blocking UDP sendto (true on POSIX; false/unsupported on Windows IOCP).
    [[nodiscard]] auto has_nonblock_udp_sendto() noexcept -> bool;
    [[nodiscard]] auto try_sendto_nonblock(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::byte const> payload) noexcept -> FastIoResult;

    // Optimistic non-blocking UDP recvfrom on Corosio sockets (true on POSIX via MSG_DONTWAIT;
    // false on Windows IOCP where Corosio sockets are blocking and must use async recv_from).
    [[nodiscard]] auto has_nonblock_udp_recvfrom() noexcept -> bool;
    // Optimistic non-blocking UDP recvfrom with truncation detection (requires FIONBIO on Windows).
    [[nodiscard]] auto try_recvfrom_nonblock(std::uintptr_t handle, std::span<std::byte> buf) noexcept
        -> FastDatagramResult;

    // Decode a platform sockaddr_storage buffer into a SocketPeer (rejects nonzero IPv6 scope_id).
    [[nodiscard]] auto decode_sockaddr_peer(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer>;
    // Same as decode_sockaddr_peer, preserving nonzero IPv6 scope_id for peer identity and scoped dials.
    [[nodiscard]] auto decode_sockaddr_peer_scoped(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer>;

    // Linux netfilter SO_ORIGINAL_DST lookup (std::nullopt on non-Linux/Windows).
    [[nodiscard]] auto query_original_dst(std::uintptr_t handle, bool ipv6,
        bool allow_scoped_dns = false) noexcept -> std::optional<OriginalDestination>;

    // Enable SO_LINGER{1, 0} for immediate RST on close.
    [[nodiscard]] auto enable_abortive_reset(std::uintptr_t handle) noexcept -> std::error_code;

    // Disable IPv4/IPv6 UDP fragmentation (IP_PMTUDISC_DO on Linux; IP_DONTFRAG on BSD/macOS/Windows).
    [[nodiscard]] auto disable_udp_fragmentation(std::uintptr_t handle) noexcept -> bool;

    // Non-blocking Linux splice(2) step (returns unsupported on non-Linux/Windows).
    [[nodiscard]] auto try_splice_nonblock(std::uintptr_t in_handle, std::uintptr_t out_handle,
        std::size_t max_bytes) noexcept -> FastIoResult;

    // Duplicate a socket handle for independent readiness watching.
    [[nodiscard]] auto duplicate_socket_handle(std::uintptr_t handle) noexcept
        -> std::expected<std::uintptr_t, std::error_code>;
    [[nodiscard]] auto duplicate_socket_fd(std::uintptr_t handle) noexcept -> std::expected<int, std::error_code>;

    // Open a non-blocking UDP socket (IPV6_V6ONLY for IPv6), bind to `local`, and return {handle, bound_peer}.
    struct BoundUdpSocketHandle {
        std::uintptr_t handle = kInvalidSocketHandle;
        SocketPeer local{};
    };
    struct BoundUdpSocket {
        int fd = -1;
        SocketPeer local{};
    };
    [[nodiscard]] auto open_bound_udp_socket_handle(SocketPeer const& local) noexcept
        -> std::expected<BoundUdpSocketHandle, std::error_code>;
    [[nodiscard]] auto open_bound_udp_socket(SocketPeer const& local) noexcept
        -> std::expected<BoundUdpSocket, std::error_code>;

    // Non-blocking sendto on a raw non-blocking UDP descriptor (both POSIX and Windows).
    [[nodiscard]] auto send_raw_datagram(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::byte const> payload) noexcept -> FastIoResult;
}
