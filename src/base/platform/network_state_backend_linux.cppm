export module platform.network_state:backend;
import platform.netlink_socket;
import platform.netlink_watch;

export namespace platform::network::detail {
    struct MonitorBackend {
        netlink::DynamicSocket query{};
        netlink::Watch watch{};
    };
}
