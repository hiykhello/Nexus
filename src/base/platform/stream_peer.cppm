export module platform.stream_peer;
import std;

export namespace platform::stream_peer_abi {
    struct Descriptor { int fd; short events, revents; };
    using Count = unsigned long;
    inline constexpr short read_hangup = 0x2000, hangup = 0x10, error = 0x8, invalid = 0x20;
}

export namespace platform {
    // Detect terminal socket state under application backpressure without
    // consuming buffered bytes or adding a read to the ordinary packet path.
    [[nodiscard]] auto stream_peer_closed(int fd) noexcept -> bool;
}
