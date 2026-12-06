// Unified cross-platform entrypoint for the persistent TUN helper binary (`nexus-tun-helper` / `nexus-tun-helper.exe`).
import desktop.tun_helper_protocol;

auto main(int argc, char** argv) -> int {
    return desktop::run_tun_helper_main(argc, argv);
}
