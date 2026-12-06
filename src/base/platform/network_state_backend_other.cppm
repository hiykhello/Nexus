export module platform.network_state:backend;

export namespace platform::network::detail {
    struct MonitorBackend {
        bool active = false;
    };
}
