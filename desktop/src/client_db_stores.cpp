module desktop.client_db;

import std;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.ui_prefs;

namespace desktop {
    auto load_host_config_from_db(
        ClientDatabase& db,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& secrets_dir,
        std::string_view control_socket,
        std::filesystem::path const& cache_dir,
        std::filesystem::path const& log_file) -> DesktopHostConfig {
        auto fallback = make_default_desktop_host_config(data_dir, control_socket, cache_dir, log_file);
        DesktopHostConfig cfg = fallback;
        if (auto raw = db.get_host_kv("desktop_host"); raw && *raw) {
            if (auto parsed = desktop_host_from_json(**raw); parsed) {
                cfg = std::move(*parsed);
                if (cfg.state_dir.empty()) cfg.state_dir = fallback.state_dir;
                if (cfg.cache_dir.empty()) cfg.cache_dir = fallback.cache_dir;
                if (cfg.log_file.empty()) cfg.log_file = fallback.log_file;
                if (cfg.control_socket.empty()) cfg.control_socket = fallback.control_socket;
                if (cfg.control_bearer_file.empty()) cfg.control_bearer_file = fallback.control_bearer_file;
            }
        }
        // WebDAV password, E2EE sync passphrase, and LAN password ALWAYS come from 0600 secret files, NEVER SQLite!
        auto secrets = load_sync_secrets(secrets_dir);
        cfg.webdav_password = std::move(secrets.webdav_password);
        cfg.sync_passphrase = std::move(secrets.sync_passphrase);
        if (!secrets.lan_password.empty()) cfg.lan_password = std::move(secrets.lan_password);
        if (!secrets.inbound_passwords.empty() && !cfg.inbounds.empty()) {
            std::unordered_map<std::string, std::string> by_key(
                secrets.inbound_passwords.begin(), secrets.inbound_passwords.end());
            for (std::size_t i = 0; i < cfg.inbounds.size(); ++i) {
                auto key = cfg.inbounds[i].tag.empty() ? std::format("#{}", i) : cfg.inbounds[i].tag;
                if (auto it = by_key.find(key); it != by_key.end() && !it->second.empty()) {
                    cfg.inbounds[i].password = it->second;
                }
            }
        }
        return cfg;
    }

    auto save_host_config_to_db(
        ClientDatabase& db,
        std::filesystem::path const& secrets_dir,
        DesktopHostConfig const& cfg) -> bool {
        if (secrets_dir.empty()) {
            return false;
        }
        auto prev_kv_exp = db.get_host_kv("desktop_host");
        if (!prev_kv_exp) {
            return false;
        }
        auto const prev_kv = std::move(*prev_kv_exp);
        auto const nonsecret_json = desktop_host_to_nonsecret_json(cfg);
        // Prepare and serialize credentials BEFORE mutating SQLite so allocation errors
        // cannot split SQLite host state from sync-creds.json.
        SyncSecrets secrets{cfg.webdav_password, cfg.sync_passphrase, cfg.lan_password, {}};
        secrets.inbound_passwords.reserve(cfg.inbounds.size());
        for (std::size_t i = 0; i < cfg.inbounds.size(); ++i) {
            if (!cfg.inbounds[i].password.empty()) {
                auto key = cfg.inbounds[i].tag.empty() ? std::format("#{}", i) : cfg.inbounds[i].tag;
                secrets.inbound_passwords.emplace_back(std::move(key), cfg.inbounds[i].password);
            }
        }
        auto const prepared_secrets = serialize_sync_secrets_json(secrets);
        if (!db.set_host_kv("desktop_host", nonsecret_json)) {
            return false;
        }
        bool committed = false;
        struct SqliteHostRollbackGuard {
            ClientDatabase& db;
            std::optional<std::string> const& prev_kv;
            bool& committed;
            ~SqliteHostRollbackGuard() {
                if (committed) return;
                try {
                    if (prev_kv.has_value()) {
                        (void)db.set_host_kv("desktop_host", *prev_kv);
                    } else {
                        (void)db.delete_host_kv("desktop_host");
                    }
                } catch (...) {
                }
            }
        } rollback_guard{db, prev_kv, committed};

        try {
            if (!write_prepared_sync_secrets(secrets_dir, prepared_secrets)) {
                return false;
            }
            committed = true;
            return true;
        } catch (...) {
            return false;
        }
    }

    auto load_ui_prefs_from_db(ClientDatabase& db) -> std::optional<UiPrefs> {
        auto raw = db.get_host_kv("ui_prefs");
        if (!raw || !*raw) return std::nullopt;
        auto parsed = ui_prefs_from_json(**raw);
        if (!parsed) return std::nullopt;
        if (auto sc = db.get_host_kv("sidebar_collapsed"); sc && *sc) {
            if (auto p = json_parse(**sc); p && std::holds_alternative<bool>(p->data)) {
                parsed->sidebar_collapsed = std::get<bool>(p->data);
            }
        }
        return *parsed;
    }

    auto save_ui_prefs_to_db(ClientDatabase& db, UiPrefs const& prefs) -> bool {
        auto r1 = db.set_host_kv("ui_prefs", ui_prefs_to_json(prefs));
        auto r2 = db.set_host_kv("sidebar_collapsed", prefs.sidebar_collapsed ? "true" : "false");
        return r1.has_value() && r2.has_value();
    }
}
