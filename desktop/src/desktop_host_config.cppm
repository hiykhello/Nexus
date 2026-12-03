export module desktop.desktop_host_config;

import std;

export namespace desktop {
    struct HostInboundConfig {
        std::string tag;
        std::string type; // "mixed" | "http" | "socks5" | "tun"
        bool enabled = true;
        std::string listen;
        bool allow_lan = false;
        std::string username;
        std::string password;
        std::string interface_name;
        std::string device_mode;
        std::int64_t mtu = 1500;
        std::string inet4_address;
        std::string inet6_address;
        bool auto_route = false;
        bool strict_route = false;
        bool route_exclude_private = true;
        std::vector<std::string> route_exclude;
        std::string udp_mapping;   // "" | "endpoint-independent" | "address-dependent" | "address-port-dependent"
        std::string udp_filtering; // "" | "endpoint-independent" | "address-dependent" | "address-port-dependent"
    };

    struct DesktopHostConfig {
        std::int64_t schema_version = 2;
        std::string platform; // "desktop-linux" | "desktop-windows" | "desktop-macos"
        std::string log_level = "info";
        std::string log_file;
        std::int64_t workers = 1;
        std::string workers_spec; // "" | "auto" | "max" | "max-<N>" | "auto-<N>"
        std::int64_t workers_max = 0; // >= 0; optional cap for workers_spec
        std::string state_dir;
        std::string cache_dir;
        std::string control_socket;
        std::string control_http_listen = "127.0.0.1:19090";
        std::string control_bearer_file;
        std::string ca_file;
        bool auto_detect_interface = true;
        bool find_process = true;
        std::int64_t max_emitted_outbounds = 2048;
        bool include_sibling_nodes_in_selector = true;
        std::int64_t max_selector_members = 128;

        // Desktop-specific runtime adapter fields (serialized into canonical HostConfig.inbounds[] for Core)
        bool enable_mixed = true;
        std::string mixed_listen = "127.0.0.1:7890";
        bool enable_socks = false;
        std::string socks_listen = "127.0.0.1:10808";
        bool enable_http = false;
        std::string http_listen = "127.0.0.1:10809";
        bool allow_lan = false;
        std::string second_local_listen;
        std::string lan_listen;
        std::string lan_username;
        std::string lan_password;
        bool enable_tun = false;
        std::string tun_interface_name = "nexus-tun0";
        std::int64_t tun_mtu = 1400;
        std::string tun_inet4 = "172.19.0.1/30";
        std::string tun_inet6;
        bool tun_auto_route = true;
        bool tun_strict_route = false;
        std::vector<std::string> tun_route_exclude;
        bool tun_route_exclude_private = true;
        std::string tun_udp_mapping = "address-port-dependent";
        std::string tun_udp_filtering;
        std::string bind_interface;
        std::string inet4_bind_address;
        std::string inet6_bind_address;

        // Optional explicit canonical v2 HostConfig.inbounds[] preserved verbatim on round-trip.
        // When empty, canonical inbounds[] are synthesized from the desktop convenience fields above.
        std::vector<HostInboundConfig> inbounds;

        // Desktop OS/UI keys (ignored by Core compiler; kept strictly in local host config)
        std::string tun_elevation_mode = "persistent"; // "persistent" | "session_only"
        std::string system_proxy_mode = "off"; // "off" | "manual" | "pac"
        std::string system_proxy_exceptions;
        std::string custom_pac_path;
        bool auto_launch = false;
        bool start_minimized = false;
        std::string theme = "system";
        std::string language = "system";

        // Local-only E2EE WebDAV sync credentials & state (NEVER written to workspace.json or sync envelope)
        std::string webdav_url;
        std::string webdav_username;
        std::string webdav_password;
        std::string sync_passphrase;
        std::string sync_device_label;
        std::string webdav_last_etag;
        std::int64_t webdav_last_revision = 0;
    };

    [[nodiscard]] auto is_valid_workers_spec(std::string_view spec) noexcept -> bool;

    [[nodiscard]] auto make_default_desktop_host_config(
        std::filesystem::path const& data_dir,
        std::string_view control_socket,
        std::filesystem::path const& cache_dir = {},
        std::filesystem::path const& log_file = {}) -> DesktopHostConfig;

    // Enforces host invariants and returns short human-readable notices when fields were adjusted.
    [[nodiscard]] auto normalize_desktop_host_config(DesktopHostConfig& cfg, bool is_en = false)
        -> std::vector<std::string>;

    struct SyncSecrets {
        std::string webdav_password;
        std::string sync_passphrase;
        std::string lan_password;
        std::vector<std::pair<std::string, std::string>> inbound_passwords;
    };

    [[nodiscard]] auto build_canonical_inbounds(DesktopHostConfig const& cfg) -> std::vector<HostInboundConfig>;
    [[nodiscard]] auto has_enabled_canonical_inbound(DesktopHostConfig const& cfg) -> bool;
    [[nodiscard]] auto select_canonical_inbound_tag(DesktopHostConfig const& cfg, std::string_view preferred = {}) -> std::string;
    // Reconciles ONLY the TUN entry when toggling TUN, preserving existing proxy inbounds[] & per-inbound credentials.
    auto reconcile_tun_inbound(DesktopHostConfig& cfg, bool enable_tun) -> void;

    [[nodiscard]] auto desktop_host_to_json(DesktopHostConfig const& cfg) -> std::string;
    // Serializes DesktopHostConfig with all secrets stripped (safe for SQLite host_kv).
    [[nodiscard]] auto desktop_host_to_nonsecret_json(DesktopHostConfig const& cfg) -> std::string;
    // Serializes canonical Workspace v2 HostConfig JSON (including inbounds[]) for Core composer.
    // Strips WebDAV/E2EE secrets, keeps LAN auth password if configured for inbound authentication.
    [[nodiscard]] auto desktop_host_to_core_json(DesktopHostConfig const& cfg) -> std::string;
    [[nodiscard]] auto desktop_host_from_json(std::string_view text) -> std::expected<DesktopHostConfig, std::string>;

    [[nodiscard]] auto load_sync_secrets(std::filesystem::path const& secrets_dir) -> SyncSecrets;
    [[nodiscard]] auto serialize_sync_secrets_json(SyncSecrets const& secrets) -> std::optional<std::string>;
    [[nodiscard]] auto write_prepared_sync_secrets(
        std::filesystem::path const& secrets_dir,
        std::optional<std::string> const& payload_json) -> bool;
    [[nodiscard]] auto save_sync_secrets(std::filesystem::path const& secrets_dir, SyncSecrets const& secrets) -> bool;

    [[nodiscard]] auto save_desktop_host_config(
        std::filesystem::path const& path,
        DesktopHostConfig const& cfg) -> bool;

    // Atomically provisions a 0600 random 32-byte hex bearer token file if missing or empty.
    [[nodiscard]] auto ensure_control_bearer_token(std::filesystem::path const& token_path) -> bool;
}
