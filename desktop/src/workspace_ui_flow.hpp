// Workspace v2 UI callback orchestration entrypoint included by desktop/src/main.cpp.
#pragma once

#include "workspace_ui_sync.hpp"
#include "workspace_sync_flow.hpp"
#include "workspace_modal_callbacks.hpp"
#include "workspace_picker_ops.hpp"
#include "workspace_profile_callbacks.hpp"
#include "workspace_advanced_callbacks.hpp"

namespace desktop_ui_helpers {
    inline auto refresh_workspace_from_disk(WorkspaceUiContext& ctx) -> void {
        if (ctx.db) {
            if (auto loaded = ctx.db->load_workspace(); loaded) ctx.doc = std::move(*loaded);
            ctx.host = desktop::load_host_config_from_db(
                *ctx.db, ctx.paths.data_dir, ctx.secrets_dir, {}, ctx.paths.cache_dir, ctx.paths.core_log_file());
            if (auto tel = ctx.db->load_telemetry(); tel) ctx.telemetry = std::move(*tel);
        }
        if (ensure_workspace_ready(ctx.doc, ctx.telemetry) && ctx.db) {
            (void)persist_workspace_db(ctx);
            (void)persist_telemetry_db(ctx);
        }
        auto notices = desktop::normalize_desktop_host_config(ctx.host, is_en_ui(ctx.ui));
        sync_workspace_to_ui(ctx);
        sync_webdav_fields_to_ui(ctx);
        ctx.ui.global<nexus_ui::WorkspaceState>().set_host_notice(
            slint::SharedString(notices.empty() ? "" : notices.front()));
        if (ctx.sync_tray) ctx.sync_tray();
    }

    inline auto bind_workspace_callbacks(WorkspaceUiContext& ctx) -> void {
        std::error_code ec;
        std::filesystem::create_directories(ctx.paths.data_dir / "runtime", ec);
        ctx.secrets_dir = ctx.paths.secrets_dir();
        ctx.config_path = ctx.paths.runtime_config_path();

        if (ctx.db) {
            auto loaded = ctx.db->load_workspace();
            ctx.doc = loaded ? std::move(*loaded) : desktop::make_default_workspace();
            ctx.host = desktop::load_host_config_from_db(
                *ctx.db, ctx.paths.data_dir, ctx.secrets_dir, {}, ctx.paths.cache_dir, ctx.paths.core_log_file());
            if (auto tel = ctx.db->load_telemetry(); tel) ctx.telemetry = std::move(*tel);
        } else {
            ctx.doc = desktop::make_default_workspace();
            ctx.host = desktop::make_default_desktop_host_config(
                ctx.paths.data_dir, {}, ctx.paths.cache_dir, ctx.paths.core_log_file());
        }
        ctx.host.control_socket.clear();

        if (ensure_workspace_ready(ctx.doc, ctx.telemetry) && ctx.db) {
            (void)persist_workspace_db(ctx);
            (void)persist_telemetry_db(ctx);
        }
        auto init_ctl = parse_host_control_config(ctx.host);
        ctx.http_ctrl.set_endpoint(init_ctl.http_host, init_ctl.http_port);
        ctx.http_ctrl.set_bearer_token(init_ctl.bearer_token);

        auto notices = desktop::normalize_desktop_host_config(ctx.host, is_en_ui(ctx.ui));
        sync_workspace_to_ui(ctx);
        bind_workspace_sync_callbacks(ctx);
        bind_structured_modal_callbacks(ctx);
        bind_picker_callbacks(ctx);
        bind_profile_callbacks(ctx);
        bind_dns_host_storage_advanced_callbacks(ctx);
        if (!notices.empty()) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_host_notice(slint::SharedString(notices.front()));
        }
    }
}
