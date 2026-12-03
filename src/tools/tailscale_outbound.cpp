module cli.tailscale_outbound;
import std;
import config;
import relay;
import cli.tailscale_endpoint;
import platform.ip_address;
import net.udp_socket;

namespace cli::tailscale_outbound {
    namespace {
        auto parse_url_host_port(std::string_view value, std::string& authority, std::string& server_name, std::uint16_t& port) -> bool {
            if (value.starts_with("https://")) value.remove_prefix(8);
            else if (value.starts_with("http://")) value.remove_prefix(7);
            else return false;
            if (auto slash = value.find('/'); slash != value.npos) value = value.substr(0, slash);
            auto colon = value.rfind(':');
            std::string_view name = value;
            std::uint16_t p = 443;
            if (colon != value.npos && !value.ends_with(']')) {
                name = value.substr(0, colon);
                auto ps = value.substr(colon + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || end != ps.data() + ps.size() || !p) return false;
            }
            if (name.empty()) return false;
            authority = std::string(value);
            server_name = std::string(name);
            port = p;
            return true;
        }

        auto parse_ip_ep(std::string_view text, std::uint16_t port = 0) -> std::optional<net::UdpEndpoint> {
            auto ip = platform::parse_ip_address(text);
            if (!ip) return {};
            auto fam = static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6);
            return net::UdpEndpoint{fam, ip->bytes, port};
        }

        auto parse_mkey(std::string_view text, std::array<std::uint8_t, 32>& out) -> bool {
            if (text.starts_with("mkey:")) text.remove_prefix(5);
            if (text.size() != 64) return false;
            for (auto& byte : out) {
                unsigned value = 0;
                auto [end, ec] = std::from_chars(text.data(), text.data() + 2, value, 16);
                if (ec != std::errc{} || end != text.data() + 2) return false;
                byte = static_cast<std::uint8_t>(value);
                text.remove_prefix(2);
            }
            return std::ranges::any_of(out, [](auto b) { return b != 0; });
        }

        auto convert_relay(config::TailscaleDerp const& d) -> std::expected<tailscale_endpoint::RelayConfig, std::string> {
            tailscale_endpoint::RelayConfig r;
            r.region = d.region;
            r.authority = d.authority.empty() ? d.host : d.authority;
            r.server_name = d.server_name.empty() ? d.host : d.server_name;
            r.ca_file = d.ca_file;
            auto ip = parse_ip_ep(d.host, d.port);
            if (!ip) return std::unexpected("Tailscale DERP server requires numeric IP until zero-pin DNS bootstrap is active");
            r.server = *ip;
            if (!d.public_key.empty() && !parse_mkey(d.public_key, r.pin))
                return std::unexpected("invalid Tailscale DERP public-key");
            return r;
        }

        auto to_endpoint_config(config::TailscaleEndpoint const& cfg, std::string_view tag)
            -> std::expected<tailscale_endpoint::Config, std::string> {
            tailscale_endpoint::Config out;
            out.name = cfg.hostname.empty() ? std::string(tag) : cfg.hostname;
            out.interface = cfg.l3.interface_name.empty() ? "ts0" : cfg.l3.interface_name;
            out.mtu = cfg.l3.mtu;
            out.ephemeral = cfg.ephemeral;
            out.accept_routes = cfg.accept_routes;
            out.discover_paths = cfg.discover_paths;
            out.exit_node_name = cfg.exit_node;
            out.exit_node_allow_lan_access = cfg.exit_node_allow_lan_access;
            out.advertise_routes = cfg.advertise_routes;
            if (cfg.ca_file) out.ca_file = *cfg.ca_file;
            out.auth_key_file = cfg.auth_key_file;
            out.state_dir = cfg.state_dir;

            std::uint16_t url_port = 443;
            if (!parse_url_host_port(cfg.control_url, out.authority, out.server_name, url_port))
                return std::unexpected("invalid Tailscale control-url");
            if (!cfg.control_server_name.empty()) out.server_name = cfg.control_server_name;
            out.control.port = cfg.control_port != 443 ? cfg.control_port : url_port;
            if (cfg.control_address) {
                auto ip = parse_ip_ep(*cfg.control_address, out.control.port);
                if (!ip) return std::unexpected("Tailscale control-address requires numeric IP in current runtime");
                out.control = *ip;
            } else {
                return std::unexpected("Tailscale zero-pin control DNS bootstrap is pending Wave 4B-2 (set control-address, control-key, ca-file)");
            }
            if (cfg.control_key) {
                if (!parse_mkey(*cfg.control_key, out.pin))
                    return std::unexpected("invalid Tailscale control-key (expected mkey:<64-hex>)");
            } else {
                return std::unexpected("Tailscale zero-pin /key auto-discovery is pending Wave 4B-2 (set control-key)");
            }
            if (auto ip = parse_ip_ep(cfg.listen_host, cfg.listen_port)) out.listen = *ip;
            else out.listen = net::UdpEndpoint{4, {127, 0, 0, 1}, cfg.listen_port};
            if (cfg.stun_server) {
                auto hp = platform::split_host_port(*cfg.stun_server, false);
                if (!hp) return std::unexpected("invalid Tailscale stun-server");
                auto ip = parse_ip_ep(hp->host, hp->port);
                if (!ip) return std::unexpected("Tailscale stun-server requires numeric IP");
                out.stun_server = *ip;
            }
            if (cfg.derp) {
                auto r = convert_relay(*cfg.derp);
                if (!r) return std::unexpected(r.error());
                out.relay = std::move(*r);
            }
            for (auto const& cand : cfg.derp_candidates) {
                auto r = convert_relay(cand);
                if (!r) return std::unexpected(r.error());
                out.relay_candidates.push_back(std::move(*r));
            }
            return out;
        }
    }

    auto prepare_one(relay::Server& server, config::TailscaleEndpoint const& cfg, std::string_view tag)
        -> std::expected<void, std::string> {
        auto opts = to_endpoint_config(cfg, tag);
        if (!opts) return std::unexpected(opts.error());
        auto mtu = opts->mtu;
        if (auto added = server.add_mesh(tailscale_endpoint::make_userspace(std::move(*opts)), mtu); !added)
            return std::unexpected(added.error());
        return {};
    }
}
