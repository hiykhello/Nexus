export module desktop.workspace_composer;

import std;
import desktop.desktop_host_config;
import desktop.workspace_models;

export namespace desktop {
    struct WorkspaceComposeResult {
        bool ok = false;
        std::string active_tag;
        std::string selector_tag = "proxy";
        std::vector<std::string> selector_members;
        std::vector<std::string> emitted_outbound_tags;
        std::vector<std::string> omitted_group_ids;
        std::vector<std::string> quarantined_rule_ids;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::vector<std::string> secret_files;
        std::string kdl;
    };

    struct WorkspaceRefreshResult {
        bool ok = false;
        std::int64_t matched_nodes = 0;
        std::int64_t added_nodes = 0;
        std::int64_t removed_nodes = 0;
        std::int64_t matched_groups = 0;
        std::int64_t added_groups = 0;
        std::int64_t removed_groups = 0;
        std::vector<std::string> removed_outbound_ids;
        std::vector<std::string> empty_group_ids;
        std::vector<std::string> broken_detour_ids;
        std::vector<std::string> quarantined_rule_ids;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::string workspace_json;
    };

    struct LiveSwitchDecision {
        bool can_live_switch = false;
        std::string selector_tag;
        std::string target_tag;
    };

    [[nodiscard]] auto sanitize_core_tag(std::string_view raw, std::string_view fallback = "node") -> std::string;

    // Resolves collision-free Core tag for live 1ms PUT /v1/groups/{tag} hot-switch (outbound or group).
    [[nodiscard]] auto resolve_live_switch_tag(WorkspaceDocument const& doc, std::string_view target_id_or_tag) -> std::string;

    [[nodiscard]] auto parse_workspace_compose_json(std::string_view json_text) -> WorkspaceComposeResult;
    [[nodiscard]] auto parse_workspace_refresh_json(std::string_view json_text) -> WorkspaceRefreshResult;

    // Enables 1ms PUT /v1/groups/{tag} live hot-switch on BOTH TUN and Non-TUN whenever Core is running
    // and target_tag is an emitted member of the target selector group.
    [[nodiscard]] auto decide_live_group_switch(
        bool core_running,
        std::string_view running_selector_tag,
        std::span<std::string const> running_selector_members,
        std::string_view target_tag) -> LiveSwitchDecision;

    [[nodiscard]] auto build_workspace_compose_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::string_view active_target_id = {},
        std::filesystem::path const& emit_kdl_file = {},
        bool gc_secrets = false,
        std::span<std::string const> previous_secrets = {}) -> std::vector<std::string>;

    [[nodiscard]] auto compose_workspace_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::string_view active_target_id = {},
        std::filesystem::path const& emit_kdl_file = {},
        bool gc_secrets = false,
        std::span<std::string const> previous_secrets = {}) -> WorkspaceComposeResult;

    [[nodiscard]] auto compose_raw_kdl_override_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& raw_kdl_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::filesystem::path const& workspace_file = {},
        bool untrusted = false,
        bool override_dns = false,
        std::filesystem::path const& emit_kdl_file = {}) -> WorkspaceComposeResult;

    [[nodiscard]] auto build_workspace_refresh_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::string_view subscription_id,
        std::filesystem::path const& payload_file,
        std::string_view format = "auto",
        std::int64_t now_ms = 0,
        std::filesystem::path const& out_workspace_file = {}) -> std::vector<std::string>;

    struct OvpnConvertedNode {
        std::string tag;
        std::string protocol = "openvpn-client";
        std::string host;
        std::int64_t port = 1194;
        std::vector<std::string> secret_files;
        std::string kdl;
        std::optional<NodeConfig> node;
    };

    struct OvpnConvertResult {
        bool ok = false;
        std::vector<OvpnConvertedNode> nodes;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
    };

    [[nodiscard]] auto build_convert_ovpn_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& ovpn_file,
        std::filesystem::path const& secrets_dir,
        bool emit_nodes_json = true) -> std::vector<std::string>;

    [[nodiscard]] auto parse_convert_ovpn_nodes_json(std::string_view json_text) -> OvpnConvertResult;

    [[nodiscard]] auto convert_ovpn_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& ovpn_file,
        std::filesystem::path const& secrets_dir) -> OvpnConvertResult;

    [[nodiscard]] auto refresh_subscription_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::string_view subscription_id,
        std::filesystem::path const& payload_file,
        std::string_view format = "auto",
        std::int64_t now_ms = 0,
        std::filesystem::path const& out_workspace_file = {}) -> WorkspaceRefreshResult;
}
