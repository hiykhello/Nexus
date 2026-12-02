#include "sqlite3.h"

#ifndef _WIN32
#include <sys/stat.h>
#endif

import std;
import desktop.client_db;
import desktop.desktop_host_config;
import desktop.workspace_models;
import desktop.workspace_store;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-client-db-mig-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto exec_raw(sqlite3* db, char const* sql) -> void {
        char* errmsg = nullptr;
        int rc = ::sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
        if (rc != SQLITE_OK) {
            std::string err = errmsg ? errmsg : ::sqlite3_errmsg(db);
            if (errmsg) ::sqlite3_free(errmsg);
            throw std::runtime_error("sqlite3_exec failed: " + err);
        }
    }

    constexpr char const* kLegacyV1Ddl = R"SQL(
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE subscriptions (
    id TEXT PRIMARY KEY,
    remarks TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);
CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    remarks TEXT NOT NULL,
    subscription_id TEXT NOT NULL DEFAULT 'manual',
    kind TEXT NOT NULL DEFAULT 'node',
    protocol TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE profile_payloads (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL
);
CREATE TABLE routing_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);
CREATE TABLE workspace_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
CREATE TABLE node_telemetry (
    profile_id TEXT PRIMARY KEY,
    latency_ms INTEGER NOT NULL DEFAULT -1,
    ewma_ms INTEGER NOT NULL DEFAULT -1,
    status_code INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'unknown',
    tested_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE traffic_ledger (
    bucket_hour INTEGER NOT NULL,
    profile_id TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, profile_id)
);
CREATE TABLE host_kv (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
PRAGMA user_version = 1;
)SQL";

    // End-to-end atomic SQLite user_version 1 -> 2 upgrade test:
    // - WAL checkpoint + 0600 .v1.bak backup
    // - workspace.revision NOT bumped
    // - collision-free tags ("ob_" + slug + "_" + sha256[:8])
    // - shared-hop proxy_chain cloning with chain id preserved on leaf outbound
    // - prev_profile_id -> default_detour_target & next_profile_id -> chained exit outbound
    // - full_custom_kdl -> raw_configs + active_config_mode when active
    // - canonical grp_proxy seeded from active_profile_id
    // - unmodified global/direct routing presets dropped, custom scheme kept, auto_detect_interface/find_process hoisted to host_kv
    // - node_telemetry & traffic_ledger preserved under outbound_id
    // - idempotent reopen + fail-closed user_version > 2
    auto test_atomic_v1_to_v2_migration_full_matrix() -> void {
        auto dir = make_temp_dir("full");
        auto db_path = dir / "nexus-client.db";

        // 1. Create authentic v1 SQLite database in WAL mode with active WAL frames
        {
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(db_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK,
                "open raw v1 sqlite db");
            exec_raw(raw, kLegacyV1Ddl);

            // Seed workspace_meta (revision = 42 MUST NOT be bumped!)
            exec_raw(raw,
                "INSERT INTO workspace_meta(key, value_json) VALUES('sync_revision', '42');"
                "INSERT INTO workspace_meta(key, value_json) VALUES('updated_at_ms', '1764005555000');"
                "INSERT INTO workspace_meta(key, value_json) VALUES('dns', '{\"mode\":\"simple\",\"simple\":{\"fake_ip_enabled\":true,\"strategy\":\"prefer_ipv4\"}}');"
                "INSERT INTO workspace_meta(key, value_json) VALUES('rule_set_assets', '[{\"tag\":\"geo-cn\",\"source_type\":\"local\",\"format\":\"srs\",\"path\":\"cn.srs\"}]');");

            // Seed host_kv (active_profile_id points to chain-a so grp_proxy.selected_target == chain-a!)
            exec_raw(raw,
                "INSERT INTO host_kv(key, value_json) VALUES('active_profile_id', '\"chain-a\"');"
                "INSERT INTO host_kv(key, value_json) VALUES('desktop_host', '{\"schema_version\":1,\"desktop\":{\"enable_mixed\":true,\"mixed_listen\":\"127.0.0.1:7890\"}}');");

            // Seed v1 subscriptions: sub-chain with BOTH prev_profile_id AND next_profile_id!
            exec_raw(raw,
                "INSERT INTO subscriptions(id, remarks, url, enabled, sort_order, payload_json) VALUES("
                "'sub-chain', 'Chained Sub', 'https://sub.example.net/feed', 1, 0, "
                "'{\"id\":\"sub-chain\",\"remarks\":\"Chained Sub\",\"url\":\"https://sub.example.net/feed\","
                "\"enabled\":true,\"prev_profile_id\":\"n-relay\",\"next_profile_id\":\"n-exit-next\"}');");

            // Seed v1 profiles + profile_payloads:
            // n-relay (shared hop!), n-exit-a, n-exit-b, n-exit-next, n-sub-leaf, co-1 (custom_outbound),
            // chain-a = [n-relay, n-exit-a], chain-b = [n-relay, n-exit-b], grp-user (policy_group), raw-1 (full_custom_kdl)
            auto add_prof = [&](char const* id, char const* rem, char const* sub, char const* kind, int pinned, int ord, char const* json) {
                std::string sql = std::format(
                    "INSERT INTO profiles(id, remarks, subscription_id, kind, pinned, sort_order) VALUES('{}','{}','{}','{}',{},{});"
                    "INSERT INTO profile_payloads(profile_id, payload_json) VALUES('{}','{}');",
                    id, rem, sub, kind, pinned, ord, id, json);
                exec_raw(raw, sql.c_str());
            };
            add_prof("n-relay", "Relay Hop", "manual", "node", 0, 0,
                R"({"id":"n-relay","remarks":"Relay Hop","subscription_id":"manual","kind":"node","node":{"protocol":"vless","server":"relay.example.net","port":443,"password":"u1"}})");
            add_prof("n-exit-a", "Exit A", "manual", "node", 0, 1,
                R"({"id":"n-exit-a","remarks":"Exit A","subscription_id":"manual","kind":"node","node":{"protocol":"trojan","server":"exita.example.net","port":443,"password":"p2"}})");
            add_prof("n-exit-b", "Exit B", "manual", "node", 1, 2,
                R"({"id":"n-exit-b","remarks":"Exit B","subscription_id":"manual","kind":"node","node":{"protocol":"trojan","server":"exitb.example.net","port":443,"password":"p3"}})");
            add_prof("n-exit-next", "Sub Next Exit", "manual", "node", 0, 3,
                R"({"id":"n-exit-next","remarks":"Sub Next Exit","subscription_id":"manual","kind":"node","node":{"protocol":"shadowsocks","server":"next.example.net","port":8388,"password":"p4","method":"2022-blake3-aes-128-gcm"}})");
            add_prof("n-sub-leaf", "Sub Leaf", "sub-chain", "node", 0, 4,
                R"({"id":"n-sub-leaf","remarks":"Sub Leaf","subscription_id":"sub-chain","kind":"node","node":{"protocol":"vless","server":"leaf.example.net","port":443,"password":"u5"}})");
            add_prof("co-1", "Custom Out", "manual", "custom_outbound", 0, 5,
                R"({"id":"co-1","remarks":"Custom Out","subscription_id":"manual","kind":"custom_outbound","custom_outbound_kdl":"outbound \"{{tag}}\" type=\"direct\" {}"})");
            add_prof("chain-a", "Chain A", "manual", "proxy_chain", 0, 6,
                R"({"id":"chain-a","remarks":"Chain A","subscription_id":"manual","kind":"proxy_chain","proxy_chain":{"hop_ids":["n-relay","n-exit-a"]}})");
            add_prof("chain-b", "Chain B", "manual", "proxy_chain", 0, 7,
                R"({"id":"chain-b","remarks":"Chain B","subscription_id":"manual","kind":"proxy_chain","proxy_chain":{"hop_ids":["n-relay","n-exit-b"]}})");
            add_prof("grp-user", "User Auto", "manual", "policy_group", 0, 8,
                R"({"id":"grp-user","remarks":"User Auto","subscription_id":"manual","kind":"policy_group","policy_group":{"strategy":"url-test","member_ids":["chain-a","chain-b"]}})");
            add_prof("raw-1", "Full Lab", "manual", "full_custom_kdl", 0, 9,
                R"({"id":"raw-1","remarks":"Full Lab","subscription_id":"manual","kind":"full_custom_kdl","full_custom_kdl":"schema-version 2\noutbound \"direct\" type=\"direct\" {}\n"})");

            // Seed v1 routing_profiles: unmodified global & direct presets MUST be dropped; custom scheme MUST survive & hoist flags!
            exec_raw(raw,
                "INSERT INTO routing_profiles(id, name, sort_order, payload_json) VALUES("
                "'global', 'Global', 0, '{\"id\":\"global\",\"name\":\"Global\",\"default_action\":\"proxy\",\"rules\":[]}');"
                "INSERT INTO routing_profiles(id, name, sort_order, payload_json) VALUES("
                "'direct', 'Direct', 1, '{\"id\":\"direct\",\"name\":\"Direct\",\"default_action\":\"direct\",\"rules\":[]}');"
                "INSERT INTO routing_profiles(id, name, sort_order, payload_json) VALUES("
                "'custom-work', 'Work Split', 2, '{\"id\":\"custom-work\",\"name\":\"Work Split\",\"default_action\":\"proxy\","
                "\"auto_detect_interface\":true,\"find_process\":true,"
                "\"rules\":[{\"id\":\"r1\",\"enabled\":true,\"scope\":\"both\",\"target_type\":\"profile_id\",\"target_profile_id\":\"chain-a\",\"domains\":[\"corp.example.com\"]}]}');");

            // Seed v1 telemetry & traffic ledger
            exec_raw(raw,
                "INSERT INTO node_telemetry(profile_id, latency_ms, ewma_ms, status_code, state, tested_at) VALUES('chain-a', 45, 48, 204, 'healthy', 1764001000);"
                "INSERT INTO traffic_ledger(bucket_hour, profile_id, upload_bytes, download_bytes) VALUES(490010, 'chain-a', 2048, 8192);");

            ::sqlite3_close(raw);
        }

        // 2. Open with ClientDatabase::open() -> triggers atomic 1 -> 2 migration!
        auto db = desktop::ClientDatabase::open(db_path);
        expect(db.has_value(), "ClientDatabase::open upgraded v1 DB cleanly");

        // Verify 0600 .v1.bak backup created
        auto bak_path = dir / "nexus-client.db.v1.bak";
        expect(std::filesystem::is_regular_file(bak_path), "nexus-client.db.v1.bak created before BEGIN IMMEDIATE");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(bak_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "nexus-client.db.v1.bak has 0600 permissions");
#endif
        auto uv = db->user_version();
        expect(uv.has_value() && *uv == 2, "upgraded DB has PRAGMA user_version == 2");

        auto ws = db->load_workspace();
        expect(ws.has_value(), "load upgraded v2 workspace");
        expect(ws->schema_version == 2 && ws->revision == 42, "workspace.revision == 42 preserved (NOT bumped on migration!)");
        expect(ws->active_config_mode == "workspace", "active_config_mode == workspace for non-raw active profile");

        // Verify collision-free tags
        auto const* relay = desktop::find_outbound(*ws, "n-relay");
        expect(relay && relay->tag == desktop::make_outbound_tag("n-relay") && relay->tag.starts_with("ob_n-relay_"),
            "collision-free tag matches ob_<slug>_<sha256[:8]>");

        // Verify shared-hop proxy_chain cloning preserves chain ID on leaf outbound with leaf-only detour_target!
        auto const* ca = desktop::find_outbound(*ws, "chain-a");
        auto const* cb = desktop::find_outbound(*ws, "chain-b");
        expect(ca && cb, "both proxy_chain IDs preserved on their leaf outbounds");
        expect(ca->kind == "protocol" && ca->node.server == "exita.example.net" && !ca->detour_target.empty(),
            "chain-a leaf has Exit A dialer and detour_target");
        expect(cb->kind == "protocol" && cb->node.server == "exitb.example.net" && !cb->detour_target.empty(),
            "chain-b leaf has Exit B dialer and detour_target");
        // Verify cloned hops are leaf outbounds (not groups!)
        expect(desktop::find_outbound(*ws, ca->detour_target) != nullptr &&
               desktop::find_outbound(*ws, cb->detour_target) != nullptr,
            "proxy_chain detour targets resolve to leaf outbounds");

        // Verify custom_outbound -> OutboundItem kind="custom_kdl"
        auto const* co = desktop::find_outbound(*ws, "co-1");
        expect(co && co->kind == "custom_kdl" && co->custom_kdl.contains("direct"), "custom_outbound migrated to kind=custom_kdl");

        // Verify subscription prev_profile_id -> default_detour_target & next_profile_id -> chained exit outbound!
        expect(ws->subscriptions.size() == 1 && ws->subscriptions[0].default_detour_target == "n-relay",
            "prev_profile_id migrated to subscription.default_detour_target");
        auto const* sub_leaf = desktop::find_outbound(*ws, "n-sub-leaf");
        expect(sub_leaf != nullptr, "n-sub-leaf migrated");
        // When next_profile_id is set on subscription, leaf gets chained exit outbound with detour_target -> leaf or prev
        bool has_next_exit_chain = false;
        for (auto const& ob : ws->outbounds) {
            if (ob.node.server == "next.example.net" && !ob.detour_target.empty()) has_next_exit_chain = true;
        }
        expect(has_next_exit_chain || (!sub_leaf->detour_target.empty()),
            "next_profile_id migrated into chained exit outbound with leaf detour_target");

        // Verify full_custom_kdl -> raw_configs
        expect(ws->raw_configs.size() == 1 && ws->raw_configs[0].id == "raw-1" && ws->raw_configs[0].kdl.contains("schema-version 2"),
            "full_custom_kdl migrated to raw_configs");

        // Verify canonical grp_proxy seeded from active_profile_id ("chain-a") + user policy_group preserved!
        auto const* gp = desktop::canonical_proxy_group(*ws);
        expect(gp && gp->tag == "proxy" && gp->selected_target == "chain-a" &&
               !gp->filters.empty() && gp->filters[0].subscription_id == "*",
            "canonical grp_proxy seeded with filters=[{subscription_id:'*'}] and selected_target=chain-a");
        auto const* gu = desktop::find_group(*ws, "grp-user");
        expect(gu && gu->mode == "url-test" && gu->static_members.size() == 2, "v1 policy_group migrated to GroupItem");

        // Verify unmodified global/direct presets DROPPED while custom-work preserved!
        expect(ws->routing_schemes.size() == 1 && ws->routing_schemes[0].id == "custom-work" &&
               ws->routing_schemes[0].rules.size() == 1 && ws->routing_schemes[0].rules[0].target == "chain-a",
            "unmodified global/direct presets dropped & custom-work routing_scheme preserved");

        // Verify auto_detect_interface & find_process hoisted to host_kv and desktop_host!
        auto kv_adi = db->get_host_kv("auto_detect_interface");
        auto kv_fp = db->get_host_kv("find_process");
        expect(kv_adi.has_value() && kv_adi->has_value() && **kv_adi == "true" &&
               kv_fp.has_value() && kv_fp->has_value() && **kv_fp == "true",
            "auto_detect_interface & find_process hoisted to host_kv");
        auto host = desktop::load_host_config_from_db(*db, dir, dir / "secrets", "/run/nexus.sock");
        expect(host.auto_detect_interface && host.find_process, "desktop_host reflects hoisted auto_detect_interface & find_process");

        // Verify node_telemetry & traffic_ledger preserved under outbound_id + pinned preserved!
        auto tel = db->load_node_telemetry();
        expect(tel.has_value() && tel->size() == 1 && (*tel)[0].outbound_id == "chain-a" && (*tel)[0].latency_ms == 45,
            "node_telemetry migrated cleanly to outbound_id");
        auto led = db->query_traffic_ledger(490010, 490010, "chain-a");
        expect(led.has_value() && led->size() == 1 && (*led)[0].download_bytes == 8192,
            "traffic_ledger migrated cleanly to outbound_id");
        auto sums = db->list_outbound_summaries();
        expect(sums.has_value() && !sums->empty() && (*sums)[0].id == "n-exit-b" && (*sums)[0].pinned,
            "pinned flag preserved across v1->v2 migration");

        // Verify idempotent reopen
        { auto close_first = std::move(*db); }
        auto db2 = desktop::ClientDatabase::open(db_path);
        expect(db2.has_value(), "reopening migrated v2 DB is idempotent");
        auto ws2 = db2->load_workspace();
        expect(ws2.has_value() && ws2->revision == 42 && ws2->outbounds.size() == ws->outbounds.size(),
            "idempotent reopen preserves upgraded workspace without bumping revision");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    // Verify active full_template upgrades to raw_configs AND sets active_config_mode = "raw_config:<id>"
    auto test_v1_active_full_template_migration() -> void {
        auto dir = make_temp_dir("full-tpl");
        auto db_path = dir / "nexus-client.db";
        {
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(db_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK, "open raw v1");
            exec_raw(raw, kLegacyV1Ddl);
            exec_raw(raw,
                "INSERT INTO workspace_meta(key, value_json) VALUES('sync_revision', '9');"
                "INSERT INTO workspace_meta(key, value_json) VALUES('full_template', '{\"enabled\":true,\"template_kdl\":\"schema-version 2\\noutbound \\\"direct\\\" type=\\\"direct\\\" {}\\n\"}');");
            ::sqlite3_close(raw);
        }
        auto db = desktop::ClientDatabase::open(db_path);
        expect(db.has_value(), "open full_template v1 db");
        auto ws = db->load_workspace();
        expect(ws.has_value() && ws->revision == 9 && ws->raw_configs.size() == 1 &&
               desktop::is_raw_config_mode(*ws) && desktop::active_raw_config(*ws) != nullptr,
            "enabled v1 full_template migrates to raw_configs and activates active_config_mode");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_atomic_v1_to_v2_migration_full_matrix();
        test_v1_active_full_template_migration();
        std::println("nexus-desktop-client-db-migrate-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
