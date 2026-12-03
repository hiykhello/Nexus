// Tests unified top-level endpoints {} WireGuard config projection & spec validation.
import std;
import config;
import relay.endpoints.wireguard_spec;
import wireguard;

namespace e = endpoint;

namespace {
    auto require(bool value, std::source_location source = std::source_location::current()) -> void {
        if (!value) {
            std::println("endpoint config failed line {}", source.line());
            throw 1;
        }
    }

    auto replace(std::string text, std::string_view before, std::string_view after) -> std::string {
        auto position = text.find(before);
        require(position != text.npos);
        text.replace(position, before.size(), after);
        return text;
    }

    std::string const complete = R"(schema-version 1
role "client"
outbounds { outbound "direct" type="direct"; }
endpoints {
    endpoint "wg" type="wireguard" {
        system #true
        interface-name "nx-wg"
        mtu 1420
        private-key-file "/secret"
        listen-port 0
        local-address "10.42.0.1/24" "fd42::1/64"
        peer {
            server host="192.0.2.2" port=51820
            public-key-file "/public-a"
            preshared-key-file "/psk-a"
            allowed-ips "10.42.0.2/32" "fd42::2/128"
        }
        peer {
            server host="192.0.2.6" port=51821
            public-key-file "/public-b"
            allowed-ips "10.42.0.3/32" "fd42::3/128"
        }
    }
}
routing { final "wg"; }
)";
}

auto main() -> int {
    try {
        auto doc = config::parse_kdl(complete);
        require(doc && doc->endpoints.size() == 1 && doc->endpoints[0].kind == config::EndpointKind::wireguard);
        auto spec = e::from_config(std::get<config::WireGuardEndpoint>(doc->endpoints[0].config), doc->endpoints[0].name);
        require(spec.has_value());
        require(spec->network.mtu == 1420 && spec->network.address_count == 2 &&
                spec->network.addresses[0].bytes[3] == 1 && spec->network.addresses[0].prefix == 24 &&
                spec->listen.port == 0 && spec->listen.family == 6 && spec->peers.size() == 2);

        auto warp_doc = config::parse_kdl(replace(complete, "private-key-file \"/secret\"",
            "private-key-file \"/secret\"\n        warp #true\n        reserved 17 34 51"));
        require(warp_doc.has_value());
        auto const& wg_w = std::get<config::WireGuardEndpoint>(warp_doc->endpoints[0].config);
        require(wg_w.warp && wg_w.reserved == std::array<std::uint8_t, 3>{17, 34, 51});

        // Duplicate allowed-ip across peers rejected by validate_spec
        auto dup_doc = config::parse_kdl(replace(complete, "10.42.0.3/32", "10.42.0.2/32"));
        require(dup_doc.has_value());
        require(!e::from_config(std::get<config::WireGuardEndpoint>(dup_doc->endpoints[0].config), "wg").has_value());

        // Captured/outer policy checks
        require(!e::outer_allowed(*spec, {4, {10, 42, 0, 2}, 51820}));
        require(e::outer_allowed(*spec, {4, {192, 0, 2, 2}, 51820}));
        require(!e::outer_allowed(*spec, {4, {0, 0, 0, 0}, 51820}));
        require(!e::outer_allowed(*spec, {4, {224, 0, 0, 1}, 51820}));
        require(!e::outer_allowed(*spec, {6, {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 51820}));

        // Legacy outbound type="wireguard" is rejected (zero-legacy cutover!)
        require(!config::parse_kdl(R"(schema-version 1
role "client"
outbounds {
    outbound "direct" type="direct"
    outbound "wg" type="wireguard" { server host="192.0.2.2" port=51820; private-key-file "/k"; peer-public-key-file "/p"; }
}
routing { final "wg"; }
)").has_value());

        std::println("endpoint_config: unified endpoints {{}} WireGuard spec projection and validation passed");
        return 0;
    } catch (int code) {
        return code;
    }
}
