// Atomic SQLite user_version 1 -> 2 migration (WAL checkpoint + 0600 .v1.bak + BEGIN IMMEDIATE).
module;

#include "sqlite3.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

module desktop.client_db;

import std;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.workspace_models;
import desktop.workspace_store;

#include "workspace_v1_upgrade.hpp"
#include "client_db_schema.hpp"

namespace desktop::db_detail {
    auto migrate_sqlite_v1_to_v2(sqlite3* db, std::filesystem::path const& db_path)
        -> std::expected<void, std::string> {
        // 1. Flush WAL into main DB file before creating atomic 0600 .v1.bak backup.
        if (auto ck = exec_sql(db, "PRAGMA wal_checkpoint(TRUNCATE);"); !ck) {
            return std::unexpected("v1->v2 wal_checkpoint failed: " + ck.error());
        }
        auto bak_path = db_path;
        bak_path += ".v1.bak";
        if (auto bk = backup_db_file_atomic_0600(db_path, bak_path); !bk) {
            return std::unexpected("v1->v2 backup failed: " + bk.error());
        }

        // 2. Atomic single-transaction upgrade (rolls back cleanly on any failure).
        TxGuard tx(db);
        if (auto b = tx.begin(); !b) return std::unexpected(b.error());

        ws_upgrade::V1WorkspaceBundle v1{};
        // Read active_profile_id from host_kv
        if (auto st = prepare_stmt(db, "SELECT value_json FROM host_kv WHERE key = 'active_profile_id';"); st) {
            if (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto p = json_parse(col_text(st->get(), 0)); p && std::holds_alternative<std::string>(p->data)) {
                    v1.active_profile_id = std::get<std::string>(p->data);
                }
            }
        }

        // Read workspace_meta
        if (auto st = prepare_stmt(db, "SELECT key, value_json FROM workspace_meta;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                auto k = col_text(st->get(), 0);
                auto v = col_text(st->get(), 1);
                if (k == "sync_revision") {
                    std::int64_t rev = 0;
                    auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), rev);
                    if (ec == std::errc{}) v1.revision = rev;
                } else if (k == "updated_at_ms") {
                    std::int64_t ts = 0;
                    auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), ts);
                    if (ec == std::errc{}) v1.updated_at_ms = ts;
                } else if (k == "dns") {
                    if (auto p = json_parse(v); p && p->is_object()) {
                        v1.dns = ws_codec::dns_from_json(std::get<JsonObject>(p->data));
                    }
                } else if (k == "rule_set_assets") {
                    if (auto p = json_parse(v); p && p->is_array()) {
                        for (auto const& e : std::get<JsonArray>(p->data)) {
                            if (e.is_object()) v1.rule_set_assets.push_back(ws_codec::rule_set_from_json(std::get<JsonObject>(e.data)));
                        }
                    }
                } else if (k == "full_template") {
                    if (auto p = json_parse(v); p && p->is_object()) {
                        auto const& fo = std::get<JsonObject>(p->data);
                        v1.full_template_enabled = json_get_bool(fo, "enabled", false);
                        v1.full_template_kdl = json_get_string(fo, "template_kdl");
                    }
                }
            }
        }

        // Read v1 subscriptions
        if (auto st = prepare_stmt(db, "SELECT payload_json FROM subscriptions ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto p = json_parse(col_text(st->get(), 0)); p && p->is_object()) {
                    v1.subscriptions.push_back(ws_upgrade::parse_v1_sub_json(std::get<JsonObject>(p->data)));
                }
            }
        }

        // Read v1 profiles + profile_payloads (preserving pinned bit)
        if (auto st = prepare_stmt(
                db,
                "SELECT p.id, p.pinned, pp.payload_json FROM profiles p "
                "JOIN profile_payloads pp ON pp.profile_id = p.id ORDER BY p.sort_order ASC, p.id ASC;");
            st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                bool const pinned = (::sqlite3_column_int(st->get(), 1) != 0);
                if (auto pj = json_parse(col_text(st->get(), 2)); pj && pj->is_object()) {
                    auto prof = ws_upgrade::parse_v1_profile_json(std::get<JsonObject>(pj->data));
                    if (prof.id.empty()) prof.id = col_text(st->get(), 0);
                    prof.pinned = pinned;
                    v1.profiles.push_back(std::move(prof));
                }
            }
        }

        // Read v1 routing_profiles
        if (auto st = prepare_stmt(db, "SELECT payload_json FROM routing_profiles ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto pj = json_parse(col_text(st->get(), 0)); pj && pj->is_object()) {
                    v1.routing_profiles.push_back(ws_upgrade::parse_v1_routing_json(std::get<JsonObject>(pj->data)));
                }
            }
        }

        // Read v1 node_telemetry & traffic_ledger (profile_id -> outbound_id 1:1)
        std::vector<NodeTelemetryRow> old_tel;
        if (auto st = prepare_stmt(db, "SELECT profile_id, latency_ms, ewma_ms, status_code, state, tested_at FROM node_telemetry;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                old_tel.push_back({
                    col_text(st->get(), 0), ::sqlite3_column_int64(st->get(), 1), ::sqlite3_column_int64(st->get(), 2),
                    ::sqlite3_column_int64(st->get(), 3), col_text(st->get(), 4), ::sqlite3_column_int64(st->get(), 5),
                });
            }
        }
        std::vector<TrafficLedgerRow> old_ledger;
        if (auto st = prepare_stmt(db, "SELECT bucket_hour, profile_id, upload_bytes, download_bytes FROM traffic_ledger;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                old_ledger.push_back({
                    ::sqlite3_column_int64(st->get(), 0), col_text(st->get(), 1),
                    ::sqlite3_column_int64(st->get(), 2), ::sqlite3_column_int64(st->get(), 3),
                });
            }
        }

        // 3. Run canonical v1 -> v2 upgrade (NEVER bumps workspace.revision!)
        auto upgraded = ws_upgrade::upgrade_v1_bundle_to_v2(v1);
        ensure_workspace_v2_invariants(upgraded.doc);

        // 4. Replace v1 tables with canonical v2 DDL
        if (auto drop = exec_sql(db,
                "DROP TABLE IF EXISTS profile_payloads;"
                "DROP TABLE IF EXISTS profiles;"
                "DROP TABLE IF EXISTS routing_profiles;"
                "DROP TABLE IF EXISTS subscriptions;"
                "DROP TABLE IF EXISTS node_telemetry;"
                "DROP TABLE IF EXISTS traffic_ledger;"
                "DELETE FROM workspace_meta;");
            !drop) {
            return std::unexpected("v1->v2 drop legacy tables failed: " + drop.error());
        }
        if (auto ddl = exec_sql(db, kSchemaV2Sql); !ddl) {
            return std::unexpected("v1->v2 create v2 schema failed: " + ddl.error());
        }

        // 5. Write upgraded v2 workspace rows (preserving pinned from v1)
        if (auto w = write_workspace_v2_rows(db, upgraded.doc, false); !w) {
            return std::unexpected("v1->v2 write workspace failed: " + w.error());
        }

        // 6. Restore node_telemetry(outbound_id) & traffic_ledger(bucket_hour, outbound_id)
        if (!old_tel.empty()) {
            auto tst = prepare_stmt(
                db,
                "INSERT OR REPLACE INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at) "
                "VALUES(?1, ?2, ?3, ?4, ?5, ?6);");
            if (!tst) return std::unexpected(tst.error());
            for (auto const& r : old_tel) {
                ::sqlite3_reset(tst->get());
                bind_text(tst->get(), 1, r.outbound_id);
                ::sqlite3_bind_int64(tst->get(), 2, r.latency_ms);
                ::sqlite3_bind_int64(tst->get(), 3, r.ewma_ms);
                ::sqlite3_bind_int64(tst->get(), 4, r.status_code);
                bind_text(tst->get(), 5, r.state);
                ::sqlite3_bind_int64(tst->get(), 6, r.tested_at);
                if (::sqlite3_step(tst->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "migrate node_telemetry"));
            }
        }
        if (!old_ledger.empty()) {
            auto lst = prepare_stmt(
                db,
                "INSERT OR REPLACE INTO traffic_ledger(bucket_hour, outbound_id, upload_bytes, download_bytes) "
                "VALUES(?1, ?2, ?3, ?4);");
            if (!lst) return std::unexpected(lst.error());
            for (auto const& r : old_ledger) {
                ::sqlite3_reset(lst->get());
                ::sqlite3_bind_int64(lst->get(), 1, r.bucket_hour);
                bind_text(lst->get(), 2, r.outbound_id);
                ::sqlite3_bind_int64(lst->get(), 3, r.upload_bytes);
                ::sqlite3_bind_int64(lst->get(), 4, r.download_bytes);
                if (::sqlite3_step(lst->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "migrate traffic_ledger"));
            }
        }

        // 7. Hoist v1 routing_profiles auto_detect_interface / find_process into host_kv (and desktop_host JSON if present)
        auto put_host_kv = [&](std::string_view k, std::string_view v) -> std::expected<void, std::string> {
            auto kv = prepare_stmt(db,
                "INSERT INTO host_kv(key, value_json) VALUES(?1, ?2) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;");
            if (!kv) return std::unexpected(kv.error());
            bind_text(kv->get(), 1, k);
            bind_text(kv->get(), 2, v);
            if (::sqlite3_step(kv->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "migrate host_kv"));
            return {};
        };
        if (upgraded.host_auto_detect_interface) {
            if (auto r = put_host_kv("auto_detect_interface", *upgraded.host_auto_detect_interface ? "true" : "false"); !r) return r;
        }
        if (upgraded.host_find_process) {
            if (auto r = put_host_kv("find_process", *upgraded.host_find_process ? "true" : "false"); !r) return r;
        }
        if (upgraded.host_auto_detect_interface || upgraded.host_find_process) {
            if (auto st = prepare_stmt(db, "SELECT value_json FROM host_kv WHERE key = 'desktop_host';"); st) {
                if (::sqlite3_step(st->get()) == SQLITE_ROW) {
                    if (auto h = desktop_host_from_json(col_text(st->get(), 0)); h) {
                        if (upgraded.host_auto_detect_interface) h->auto_detect_interface = *upgraded.host_auto_detect_interface;
                        if (upgraded.host_find_process) h->find_process = *upgraded.host_find_process;
                        if (auto r = put_host_kv("desktop_host", desktop_host_to_nonsecret_json(*h)); !r) return r;
                    }
                }
            }
        }

        if (auto uv = exec_sql(db, "PRAGMA user_version = 2;"); !uv) return std::unexpected(uv.error());
        return tx.commit();
    }
}
