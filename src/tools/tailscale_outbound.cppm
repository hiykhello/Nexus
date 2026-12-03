export module cli.tailscale_outbound;
import std;
import config;
import relay;

export namespace cli::tailscale_outbound {
    auto prepare_one(relay::Server&, config::TailscaleEndpoint const&, std::string_view tag) -> std::expected<void, std::string>;
}
