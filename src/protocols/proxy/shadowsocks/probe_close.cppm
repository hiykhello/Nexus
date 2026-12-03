export module shadowsocks.probe_close;
import std;
import platform.socket_fast_io;

export namespace shadowsocks::detail {
    // Configure before closing an unauthenticated TCP connection. The caller
    // must still close the socket and handle failure to configure the option.
    inline auto prepare_probe_reset(int fd) noexcept -> std::error_code {
        return platform::enable_abortive_reset(platform::to_socket_handle(fd));
    }
}
