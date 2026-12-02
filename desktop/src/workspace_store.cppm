export module desktop.workspace_store;

import std;
import desktop.workspace_models;

export namespace desktop {
    [[nodiscard]] auto make_default_workspace() -> WorkspaceDocument;

    // Ensures canonical grp_proxy, collision-free immutable tags, valid active_routing_scheme_id & active_config_mode.
    auto ensure_workspace_v2_invariants(WorkspaceDocument& doc) -> void;

    [[nodiscard]] auto workspace_to_json(WorkspaceDocument const& doc) -> std::string;
    // Parses both schema_version=2 and legacy schema_version=1 (transparently up-converting without bumping revision).
    [[nodiscard]] auto workspace_from_json(std::string_view text, std::string_view active_profile_id = {})
        -> std::expected<WorkspaceDocument, std::string>;

    [[nodiscard]] auto load_workspace(std::filesystem::path const& path) -> std::expected<WorkspaceDocument, std::string>;
    [[nodiscard]] auto save_workspace_atomic(std::filesystem::path const& path, WorkspaceDocument const& doc) -> bool;

    [[nodiscard]] auto is_safe_subscription_link(std::string_view url) noexcept -> bool;
    [[nodiscard]] auto sanitize_workspace_id(std::string_view raw) -> std::string;

    [[nodiscard]] auto make_outbound_tag(std::string_view id) -> std::string;
    [[nodiscard]] auto make_group_tag(std::string_view id) -> std::string;

    // Lookup & display helpers (NEVER leak raw ob_xxx/grp_xxx tags to normal UI!)
    [[nodiscard]] auto is_raw_config_mode(WorkspaceDocument const& doc) noexcept -> bool;
    [[nodiscard]] auto active_raw_config_id(WorkspaceDocument const& doc) noexcept -> std::string_view;
    [[nodiscard]] auto find_outbound(WorkspaceDocument const& doc, std::string_view id_or_tag) -> OutboundItem const*;
    [[nodiscard]] auto find_group(WorkspaceDocument const& doc, std::string_view id_or_tag) -> GroupItem const*;
    [[nodiscard]] auto find_routing_scheme(WorkspaceDocument const& doc, std::string_view id) -> RoutingScheme const*;
    [[nodiscard]] auto active_routing_scheme(WorkspaceDocument const& doc) -> RoutingScheme const*;
    [[nodiscard]] auto active_raw_config(WorkspaceDocument const& doc) -> RawConfigItem const*;
    [[nodiscard]] auto canonical_proxy_group(WorkspaceDocument const& doc) -> GroupItem const*;

    [[nodiscard]] auto resolve_display_name(
        WorkspaceDocument const& doc, std::string_view ref_or_tag, bool is_en = true) -> std::string;
    [[nodiscard]] auto resolve_target_tag(WorkspaceDocument const& doc, std::string_view ref) -> std::string;
    [[nodiscard]] auto resolve_target_id_by_tag(WorkspaceDocument const& doc, std::string_view tag) -> std::string;
}
