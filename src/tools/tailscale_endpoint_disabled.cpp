module cli.tailscale_endpoint;
import std;
import relay;

namespace cli::tailscale_endpoint {
    auto run(Config const&, bool, bool) -> int { return 1; }
    auto make_userspace(Config) -> relay::MeshLink { return {}; }
}
