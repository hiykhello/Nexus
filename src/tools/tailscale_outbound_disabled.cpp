module cli.tailscale_outbound;
import std;
import config;
import relay;

namespace cli::tailscale_outbound {
    auto prepare_one(relay::Server&, config::TailscaleEndpoint const&, std::string_view)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
}
