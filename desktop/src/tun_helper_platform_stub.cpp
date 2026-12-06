module desktop.tun_helper_protocol;

namespace desktop {
    auto tun_helper_rpc(TunHelperCommand, int) -> TunHelperReply {
        return {false, false, 0, "persistent helper not used on this platform"};
    }

    auto run_tun_helper_main(int, char**) -> int {
        return 1;
    }
}
