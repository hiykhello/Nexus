// Workspace v2 JSON codec helpers for NodeExtraConfig (modern proxies & L3 endpoints).
#pragma once

namespace desktop::ws_codec {
    inline auto node_extra_to_json(NodeExtraConfig const& e) -> JsonValue {
        JsonObject extra{
            {"hy2_ports", e.hy2_ports}, {"hy2_hop_interval_ms", e.hy2_hop_interval_ms},
            {"hy2_up_mbps", e.hy2_up_mbps}, {"hy2_down_mbps", e.hy2_down_mbps},
            {"hy2_salamander_password", e.hy2_salamander_password},
            {"tuic_congestion_control", e.tuic_congestion_control},
            {"tuic_udp_over_stream", e.tuic_udp_over_stream},
            {"wg_peer_public_key", e.wg_peer_public_key}, {"wg_preshared_key", e.wg_preshared_key},
            {"wg_local_addresses", json_from_string_vec(e.wg_local_addresses)},
            {"wg_reserved", e.wg_reserved}, {"wg_mtu", e.wg_mtu},
            {"masque_mode", e.masque_mode}, {"masque_path", e.masque_path},
            {"masque_local_addresses", json_from_string_vec(e.masque_local_addresses)},
            {"masque_authority", e.masque_authority}, {"masque_version", e.masque_version},
            {"masque_remote_public_key", e.masque_remote_public_key},
            {"masque_advertise_routes", json_from_string_vec(e.masque_advertise_routes)},
            {"masque_mtu", e.masque_mtu},
            {"naive_protocol", e.naive_protocol},
            {"snell_version", e.snell_version}, {"snell_mode", e.snell_mode},
            {"snell_obfs", e.snell_obfs}, {"snell_obfs_host", e.snell_obfs_host},
            {"snell_userkey", e.snell_userkey},
            {"shadowtls_strict_tls13", e.shadowtls_strict_tls13},
            {"ssh_host_key_sha256", json_from_string_vec(e.ssh_host_key_sha256)},
            {"endpoint_system", e.endpoint_system},
            {"endpoint_interface_name", e.endpoint_interface_name},
            {"endpoint_on_demand", e.endpoint_on_demand},
            {"ts_control_url", e.ts_control_url}, {"ts_auth_key", e.ts_auth_key},
            {"ts_state_dir", e.ts_state_dir}, {"ts_hostname", e.ts_hostname},
            {"ts_ephemeral", e.ts_ephemeral}, {"ts_accept_routes", e.ts_accept_routes},
            {"ts_exit_node", e.ts_exit_node}, {"ts_exit_node_allow_lan", e.ts_exit_node_allow_lan},
            {"ts_advertise_routes", json_from_string_vec(e.ts_advertise_routes)},
            {"ovpn_transport", e.ovpn_transport}, {"ovpn_cipher", e.ovpn_cipher},
            {"ovpn_data_ciphers", json_from_string_vec(e.ovpn_data_ciphers)},
            {"ovpn_tls_auth_mode", e.ovpn_tls_auth_mode},
            {"ovpn_static_key_pem", e.ovpn_static_key_pem},
            {"ovpn_tls_auth_sha1", e.ovpn_tls_auth_sha1},
            {"ovpn_mtu", e.ovpn_mtu}, {"ovpn_mss_fix", e.ovpn_mss_fix},
            {"ovpn_route_no_pull", e.ovpn_route_no_pull}, {"ovpn_reneg_sec", e.ovpn_reneg_sec},
            {"ovpn_keepalive_s", e.ovpn_keepalive_s},
            {"ovpn_keepalive_timeout_s", e.ovpn_keepalive_timeout_s},
            {"ovpn_explicit_exit_notify", e.ovpn_explicit_exit_notify},
            {"ovpn_remotes", json_from_string_vec(e.ovpn_remotes)},
            {"oc_group", e.oc_group}, {"oc_cookie", e.oc_cookie},
            {"oc_token_mode", e.oc_token_mode}, {"oc_token_secret", e.oc_token_secret},
            {"oc_dtls", e.oc_dtls}, {"oc_user_agent", e.oc_user_agent}, {"oc_mtu", e.oc_mtu},
        };
        if (e.ovpn_key_direction.has_value()) {
            extra.emplace_back("ovpn_key_direction", *e.ovpn_key_direction);
        }
        return JsonValue(std::move(extra));
    }

    inline auto node_extra_from_json(JsonObject const& o) -> NodeExtraConfig {
        NodeExtraConfig e{};
        e.hy2_ports = json_get_string(o, "hy2_ports");
        e.hy2_hop_interval_ms = json_get_i64(o, "hy2_hop_interval_ms", 0);
        e.hy2_up_mbps = json_get_i64(o, "hy2_up_mbps", 0);
        e.hy2_down_mbps = json_get_i64(o, "hy2_down_mbps", 0);
        e.hy2_salamander_password = json_get_string(o, "hy2_salamander_password");
        e.tuic_congestion_control = json_get_string(o, "tuic_congestion_control");
        e.tuic_udp_over_stream = json_get_bool(o, "tuic_udp_over_stream", false);
        e.wg_peer_public_key = json_get_string(o, "wg_peer_public_key");
        e.wg_preshared_key = json_get_string(o, "wg_preshared_key");
        e.wg_local_addresses = json_get_string_vec(o, "wg_local_addresses");
        e.wg_reserved = json_get_string(o, "wg_reserved");
        e.wg_mtu = json_get_i64(o, "wg_mtu", 1420);
        e.masque_mode = json_get_string(o, "masque_mode");
        e.masque_path = json_get_string(o, "masque_path");
        e.masque_local_addresses = json_get_string_vec(o, "masque_local_addresses");
        e.masque_authority = json_get_string(o, "masque_authority");
        e.masque_version = json_get_i64(o, "masque_version", 3);
        e.masque_remote_public_key = json_get_string(o, "masque_remote_public_key");
        e.masque_advertise_routes = json_get_string_vec(o, "masque_advertise_routes");
        e.masque_mtu = json_get_i64(o, "masque_mtu", 0);
        e.naive_protocol = json_get_string(o, "naive_protocol");
        e.snell_version = json_get_i64(o, "snell_version", 5);
        e.snell_mode = json_get_string(o, "snell_mode");
        e.snell_obfs = json_get_string(o, "snell_obfs");
        e.snell_obfs_host = json_get_string(o, "snell_obfs_host");
        e.snell_userkey = json_get_string(o, "snell_userkey");
        e.shadowtls_strict_tls13 = json_get_bool(o, "shadowtls_strict_tls13", true);
        e.ssh_host_key_sha256 = json_get_string_vec(o, "ssh_host_key_sha256");
        e.endpoint_system = json_get_bool(o, "endpoint_system", false);
        e.endpoint_interface_name = json_get_string(o, "endpoint_interface_name");
        e.endpoint_on_demand = json_get_bool(o, "endpoint_on_demand", false);
        e.ts_control_url = json_get_string(o, "ts_control_url");
        e.ts_auth_key = json_get_string(o, "ts_auth_key");
        e.ts_state_dir = json_get_string(o, "ts_state_dir");
        e.ts_hostname = json_get_string(o, "ts_hostname");
        e.ts_ephemeral = json_get_bool(o, "ts_ephemeral", false);
        e.ts_accept_routes = json_get_bool(o, "ts_accept_routes", false);
        e.ts_exit_node = json_get_string(o, "ts_exit_node");
        e.ts_exit_node_allow_lan = json_get_bool(o, "ts_exit_node_allow_lan", false);
        e.ts_advertise_routes = json_get_string_vec(o, "ts_advertise_routes");
        e.ovpn_transport = json_get_string(o, "ovpn_transport", "udp");
        e.ovpn_cipher = json_get_string(o, "ovpn_cipher");
        e.ovpn_data_ciphers = json_get_string_vec(o, "ovpn_data_ciphers");
        e.ovpn_tls_auth_mode = json_get_string(o, "ovpn_tls_auth_mode");
        e.ovpn_static_key_pem = json_get_string(o, "ovpn_static_key_pem");
        if (auto const* kd = json_find(o, "ovpn_key_direction"); kd && kd->is_i64()) {
            e.ovpn_key_direction = std::get<std::int64_t>(kd->data);
        }
        e.ovpn_tls_auth_sha1 = json_get_bool(o, "ovpn_tls_auth_sha1", false);
        e.ovpn_mtu = json_get_i64(o, "ovpn_mtu", 0);
        e.ovpn_mss_fix = json_get_i64(o, "ovpn_mss_fix", 0);
        e.ovpn_route_no_pull = json_get_bool(o, "ovpn_route_no_pull", false);
        e.ovpn_reneg_sec = json_get_i64(o, "ovpn_reneg_sec", 0);
        e.ovpn_keepalive_s = json_get_i64(o, "ovpn_keepalive_s", 0);
        e.ovpn_keepalive_timeout_s = json_get_i64(o, "ovpn_keepalive_timeout_s", 0);
        e.ovpn_explicit_exit_notify = json_get_i64(o, "ovpn_explicit_exit_notify", 0);
        e.ovpn_remotes = json_get_string_vec(o, "ovpn_remotes");
        e.oc_group = json_get_string(o, "oc_group");
        e.oc_cookie = json_get_string(o, "oc_cookie");
        e.oc_token_mode = json_get_string(o, "oc_token_mode");
        e.oc_token_secret = json_get_string(o, "oc_token_secret");
        e.oc_dtls = json_get_bool(o, "oc_dtls", true);
        e.oc_user_agent = json_get_string(o, "oc_user_agent");
        e.oc_mtu = json_get_i64(o, "oc_mtu", 0);
        return e;
    }
}
