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

    inline auto extract_host_sync_secrets(desktop::DesktopHostConfig const& cfg) -> desktop::SyncSecrets {
        desktop::SyncSecrets secrets{cfg.webdav_password, cfg.sync_passphrase, cfg.lan_password, {}};
        for (std::size_t i = 0; i < cfg.inbounds.size(); ++i) {
            if (!cfg.inbounds[i].password.empty()) {
                auto key = cfg.inbounds[i].tag.empty() ? std::format("#{}", i) : cfg.inbounds[i].tag;
                secrets.inbound_passwords.emplace_back(std::move(key), cfg.inbounds[i].password);
            }
        }
        return secrets;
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
        auto const prev_secrets = extract_host_sync_secrets(host);
        auto const next_secrets = extract_host_sync_secrets(next_host);
        if (!desktop::save_sync_secrets(secrets_dir, next_secrets)) {
            if (error_out) *error_out = "failed to persist sync secrets";
            return false;
        }
        auto const nonsecret_json = desktop::desktop_host_to_nonsecret_json(next_host);
        auto committed = db->commit_pull_state_atomic(next_doc, "desktop_host", nonsecret_json, next_telemetry);
        if (!committed) {
            (void)desktop::save_sync_secrets(secrets_dir, prev_secrets);
            if (error_out) *error_out = committed.error();
            return false;
        }
        doc = std::move(next_doc);
        host = std::move(next_host);
        telemetry = std::move(next_telemetry);
        return true;
    }
}
