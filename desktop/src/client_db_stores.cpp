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
        } else {
            // Apply v1->v2 hoisted routing flags if desktop_host was not saved yet
            if (auto adi = db.get_host_kv("auto_detect_interface"); adi && *adi) {
                if (auto p = json_parse(**adi); p && std::holds_alternative<bool>(p->data)) {
                    cfg.auto_detect_interface = std::get<bool>(p->data);
                }
            }
            if (auto fp = db.get_host_kv("find_process"); fp && *fp) {
                if (auto p = json_parse(**fp); p && std::holds_alternative<bool>(p->data)) {
                    cfg.find_process = std::get<bool>(p->data);
                }
            }
        }
        // WebDAV password, E2EE sync passphrase, and LAN password ALWAYS come from 0600 secret files, NEVER SQLite!
        auto secrets = load_sync_secrets(secrets_dir);
        cfg.webdav_password = std::move(secrets.webdav_password);
        cfg.sync_passphrase = std::move(secrets.sync_passphrase);
        if (!secrets.lan_password.empty()) cfg.lan_password = std::move(secrets.lan_password);
        return cfg;
    }

    auto save_host_config_to_db(
        ClientDatabase& db,
        std::filesystem::path const& secrets_dir,
        DesktopHostConfig const& cfg) -> bool {
        if (!save_sync_secrets(secrets_dir, {cfg.webdav_password, cfg.sync_passphrase, cfg.lan_password})) {
            return false;
        }
        auto const nonsecret_json = desktop_host_to_nonsecret_json(cfg);
        return db.set_host_kv("desktop_host", nonsecret_json).has_value();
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
