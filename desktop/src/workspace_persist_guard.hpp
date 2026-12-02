// Transactional SQLite persistence guards so UI state, checkpoints, and success toasts never advance on DB failure.
#pragma once

namespace desktop_ui_helpers {
    inline auto try_commit_workspace_change(
        desktop::ClientDatabase* db,
        desktop::WorkspaceDocument& doc,
        desktop::WorkspaceDocument candidate,
        std::string* error_out = nullptr) -> bool {
        if (!db) {
            if (error_out) *error_out = "database unavailable";
            return false;
        }
        auto saved = db->save_workspace(candidate);
        if (!saved) {
            if (error_out) *error_out = saved.error();
            return false;
        }
        doc = std::move(candidate);
        return true;
    }

    inline auto try_commit_host_change(
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::DesktopHostConfig& host,
        desktop::DesktopHostConfig candidate,
        std::string* error_out = nullptr) -> bool {
        if (!db) {
            if (error_out) *error_out = "database unavailable";
            return false;
        }
        if (!desktop::save_host_config_to_db(*db, secrets_dir, candidate)) {
            if (error_out) *error_out = "failed to persist host config";
            return false;
        }
        host = std::move(candidate);
        return true;
    }

    inline auto try_commit_pull_state(
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::WorkspaceDocument& doc,
        desktop::DesktopHostConfig& host,
        desktop::TelemetryStoreData& telemetry,
        desktop::WorkspaceDocument next_doc,
        desktop::DesktopHostConfig next_host,
        desktop::TelemetryStoreData next_telemetry,
        std::string* error_out = nullptr) -> bool {
        if (!db) {
            if (error_out) *error_out = "database unavailable";
            return false;
        }
        auto saved_ws = db->save_workspace(next_doc);
        if (!saved_ws) {
            if (error_out) *error_out = saved_ws.error();
            return false;
        }
        if (!desktop::save_host_config_to_db(*db, secrets_dir, next_host)) {
            (void)db->save_workspace(doc);
            if (error_out) *error_out = "failed to persist sync checkpoint";
            return false;
        }
        auto saved_tel = db->save_telemetry(next_telemetry);
        if (!saved_tel) {
            (void)db->save_workspace(doc);
            (void)desktop::save_host_config_to_db(*db, secrets_dir, host);
            if (error_out) *error_out = saved_tel.error();
            return false;
        }
        doc = std::move(next_doc);
        host = std::move(next_host);
        telemetry = std::move(next_telemetry);
        return true;
    }
}
