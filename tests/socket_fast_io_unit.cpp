// Pass B1 audit unit tests: B-H1 (sockaddr sa_family offset) + B-M13 (pointer-width socket handles).
import std;
import config;
import platform.socket_fast_io;
import platform.socket_options;
import relay.listener_options;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }

    auto test_udp_handle_roundtrip(bool ipv6) -> void {
        platform::SocketPeer local{};
        local.family = ipv6 ? 6 : 4;
        if (ipv6) local.address[15] = 1;
        else { local.address[0] = 127; local.address[3] = 1; }
        local.port = 0;

        auto rx = platform::open_bound_udp_socket_handle(local);
        if (!rx) {
            if (ipv6 && (rx.error() == std::errc::address_family_not_supported ||
                         rx.error() == std::errc::address_not_available ||
                         rx.error() == std::errc::network_unreachable)) return;
            require(false, "open rx bound UDP handle: " + rx.error().message());
        }
        auto tx = platform::open_bound_udp_socket_handle(local);
        require(tx.has_value(), "open tx bound UDP handle");
        struct CloseGuard { std::uintptr_t h; ~CloseGuard() { platform::close_unadopted_socket(h); } }
            g_rx{rx->handle}, g_tx{tx->handle};

        require(rx->handle != platform::kInvalidSocketHandle && tx->handle != platform::kInvalidSocketHandle,
                "bound UDP handles valid");
        require(rx->local.port != 0 && tx->local.port != 0, "ephemeral UDP ports assigned");
        require(rx->local.family == local.family && tx->local.family == local.family,
                "B-H1 open_bound_udp_socket_handle decoded sa_family");

        // Exercise pointer-width duplicate_socket_handle + close_unadopted_socket (B-M13).
        auto dup = platform::duplicate_socket_handle(tx->handle);
        require(dup.has_value() && *dup != platform::kInvalidSocketHandle, "duplicate_socket_handle");
        CloseGuard g_dup{*dup};

        std::array<std::uint8_t, 8> payload{1, 2, 3, 4, 5, 6, 7, 8};
        auto sent = platform::try_sendto_nonblock(*dup, rx->local, std::as_bytes(std::span(payload)));
        require(sent.status == platform::FastIoStatus::ok && sent.bytes == payload.size(),
                "try_sendto_nonblock over duplicated handle");

        std::array<std::uint8_t, 64> buf{};
        platform::FastDatagramResult got{};
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::chrono::steady_clock::now() < deadline) {
            got = platform::try_recvfrom_nonblock(rx->handle, std::as_writable_bytes(std::span(buf)));
            if (got.status == platform::FastIoStatus::ok) break;
            require(got.status == platform::FastIoStatus::would_block, "try_recvfrom_nonblock status");
            std::this_thread::yield();
        }
        require(got.status == platform::FastIoStatus::ok && got.bytes == payload.size(), "received UDP datagram");
        require(std::ranges::equal(std::span(buf).first(got.bytes), payload), "payload matches");
        require(got.source.family == local.family, "B-H1 decoded sa_family matches");
        require(got.source.port == tx->local.port, "B-H1 decoded peer port matches");
        require(std::ranges::equal(std::span(got.source.address).first(ipv6 ? 16 : 4),
                                   std::span(local.address).first(ipv6 ? 16 : 4)), "B-H1 decoded peer IP matches");

        // Truncated sockaddr buffers must safely fail closed without OOB reads.
        std::array<std::uint8_t, 2> tiny{};
        require(!platform::decode_sockaddr_peer(tiny.data(), tiny.size()).has_value(),
                "B-H1 truncated sockaddr rejected");
        require(!platform::decode_sockaddr_peer(nullptr, 16).has_value(),
                "B-H1 null sockaddr rejected");
    }

    auto test_pointer_width_socket_options() -> void {
        auto h = platform::open_physical_socket_handle(false, false, false, {});
        require(h.has_value() && *h != platform::kInvalidSocketHandle, "open_physical_socket_handle");
        struct Guard { std::uintptr_t v; ~Guard() { platform::close_unadopted_socket(v); } } guard{*h};

        platform::TcpSocketOptions opts;
        opts.binding.reuse_addr = true;
        require(!platform::apply_tcp_options(*h, opts), "apply_tcp_options(uintptr_t)");
        platform::tune_tcp_low_latency(*h);
        config::ListenOptions listen_opts{};
        require(!relay::apply_tcp_listen_options(*h, listen_opts, false),
                "apply_tcp_listen_options(uintptr_t)");

        // Invalid sentinel must fail cleanly without truncating.
        require(platform::apply_tcp_options(platform::kInvalidSocketHandle, opts) ==
                std::errc::bad_file_descriptor, "kInvalidSocketHandle rejected by apply_tcp_options");
        require(!platform::duplicate_socket_handle(platform::kInvalidSocketHandle).has_value(),
                "kInvalidSocketHandle rejected by duplicate_socket_handle");

        // R2B1-H2/H3 + #419: platform socket capability & listener configuration helpers.
        require(platform::default_listen_backlog() > 0, "default_listen_backlog > 0");
#if defined(_WIN32)
        require(!platform::has_nonblock_udp_recvfrom(), "Windows IOCP UDP sockets use cancellable async recv_from");
        require(!platform::supports_reuse_port(), "Windows does not support POSIX SO_REUSEPORT");
        require(platform::socket_requires_cancel_before_release(), "Windows requires cancel before release");
#else
        require(platform::has_nonblock_udp_recvfrom(), "POSIX supports non-blocking UDP burst recvfrom");
        require(platform::supports_reuse_port(), "POSIX supports SO_REUSEPORT");
        require(!platform::socket_requires_cancel_before_release(), "POSIX does not require cancel before release");
#endif
        require(!platform::configure_tcp_listener_socket(*h, true, false, false, false, false),
                "configure_tcp_listener_socket on valid handle");
        require(platform::configure_tcp_listener_socket(platform::kInvalidSocketHandle, true, false, false, false, false) ==
                std::errc::bad_file_descriptor, "configure_tcp_listener_socket rejects invalid handle");
        auto uh = platform::open_physical_socket_handle(true, false, false, {});
        require(uh.has_value() && *uh != platform::kInvalidSocketHandle, "open_physical_socket_handle(udp)");
        Guard uguard{*uh};
        require(!platform::configure_udp_listener_socket(*uh, true, std::nullopt, false),
                "configure_udp_listener_socket on valid handle");
        require(platform::configure_udp_listener_socket(platform::kInvalidSocketHandle, true, std::nullopt, false) ==
                std::errc::bad_file_descriptor, "configure_udp_listener_socket rejects invalid handle");
    }
}

auto main() -> int {
    test_udp_handle_roundtrip(false);
    test_udp_handle_roundtrip(true);
    test_pointer_width_socket_options();
    std::println("socket_fast_io_unit: ALL PASSED");
    return 0;
}
