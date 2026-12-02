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
import desktop.mini_json;
import desktop.workspace_models;
import desktop.workspace_store;

#include "workspace_json_codec.hpp"
#include "client_db_schema.hpp"

namespace desktop::db_detail {
    auto write_workspace_v2_rows(sqlite3* db, WorkspaceDocument const& doc, bool preserve_existing_pins)
        -> std::expected<void, std::string> {
        std::unordered_set<std::string> pinned_ids;
        if (preserve_existing_pins) {
            if (auto ps = prepare_stmt(db, "SELECT id FROM outbounds WHERE pinned != 0;"); ps) {
                while (::sqlite3_step(ps->get()) == SQLITE_ROW) pinned_ids.insert(col_text(ps->get(), 0));
            }
        }
        if (auto clr = exec_sql(db,
                "DELETE FROM subscriptions; DELETE FROM outbounds; DELETE FROM groups; "
                "DELETE FROM routing_schemes; DELETE FROM raw_configs;");
            !clr) {
            return std::unexpected(clr.error());
        }

        auto sub_st = prepare_stmt(
            db,
            "INSERT INTO subscriptions(id, name, kind, full_config_mode, default_detour_target, url, enabled, sort_order, payload_json, updated_at) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);");
        if (!sub_st) return std::unexpected(sub_st.error());
        for (std::size_t i = 0; i < doc.subscriptions.size(); ++i) {
            auto const& s = doc.subscriptions[i];
            auto payload = json_stringify(ws_codec::sub_to_json(s), false);
            ::sqlite3_reset(sub_st->get());
            bind_text(sub_st->get(), 1, s.id);
            bind_text(sub_st->get(), 2, s.name.empty() ? s.id : s.name);
            bind_text(sub_st->get(), 3, s.kind.empty() ? std::string_view("node_list") : std::string_view(s.kind));
            bind_text(sub_st->get(), 4, s.full_config_mode.empty() ? std::string_view("imported_graph") : std::string_view(s.full_config_mode));
            bind_text(sub_st->get(), 5, s.default_detour_target);
            bind_text(sub_st->get(), 6, s.url);
            ::sqlite3_bind_int(sub_st->get(), 7, s.enabled ? 1 : 0);
            ::sqlite3_bind_int64(sub_st->get(), 8, static_cast<sqlite3_int64>(i));
            bind_text(sub_st->get(), 9, payload);
            ::sqlite3_bind_int64(sub_st->get(), 10, s.updated_at_ms);
            if (::sqlite3_step(sub_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert subscription"));
        }

        auto ob_st = prepare_stmt(
            db,
            "INSERT INTO outbounds(id, tag, name, kind, subscription_id, protocol, server, port, detour_target, detour_broken, pinned, sort_order, updated_at) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);");
        if (!ob_st) return std::unexpected(ob_st.error());
        auto pay_st = prepare_stmt(db, "INSERT INTO outbound_payloads(outbound_id, payload_json) VALUES(?1, ?2);");
        if (!pay_st) return std::unexpected(pay_st.error());
        for (std::size_t i = 0; i < doc.outbounds.size(); ++i) {
            auto ob = doc.outbounds[i];
            if (ob.tag.empty()) ob.tag = make_outbound_tag(ob.id);
            bool const pinned = ob.pinned || pinned_ids.contains(ob.id);
            ob.pinned = pinned;
            auto payload = json_stringify(ws_codec::outbound_to_json(ob), false);
            ::sqlite3_reset(ob_st->get());
            bind_text(ob_st->get(), 1, ob.id);
            bind_text(ob_st->get(), 2, ob.tag);
            bind_text(ob_st->get(), 3, ob.name.empty() ? ob.id : ob.name);
            bind_text(ob_st->get(), 4, ob.kind);
            bind_text(ob_st->get(), 5, ob.subscription_id);
            bind_text(ob_st->get(), 6, ob.kind == "protocol" ? std::string_view(ob.node.protocol) : std::string_view{});
            bind_text(ob_st->get(), 7, ob.kind == "protocol" ? std::string_view(ob.node.server) : std::string_view{});
            ::sqlite3_bind_int64(ob_st->get(), 8, ob.kind == "protocol" ? ob.node.port : 0);
            bind_text(ob_st->get(), 9, ob.detour_target);
            ::sqlite3_bind_int(ob_st->get(), 10, ob.detour_broken ? 1 : 0);
            ::sqlite3_bind_int(ob_st->get(), 11, pinned ? 1 : 0);
            ::sqlite3_bind_int64(ob_st->get(), 12, static_cast<sqlite3_int64>(i));
            ::sqlite3_bind_int64(ob_st->get(), 13, doc.updated_at_ms);
            if (::sqlite3_step(ob_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert outbound"));
            ::sqlite3_reset(pay_st->get());
            bind_text(pay_st->get(), 1, ob.id);
            bind_text(pay_st->get(), 2, payload);
            if (::sqlite3_step(pay_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert outbound_payload"));
        }

        auto grp_st = prepare_stmt(
            db,
            "INSERT INTO groups(id, tag, name, mode, subscription_id, selected_target, sort_order, payload_json, updated_at) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);");
        if (!grp_st) return std::unexpected(grp_st.error());
        for (std::size_t i = 0; i < doc.groups.size(); ++i) {
            auto g = doc.groups[i];
            if (g.tag.empty()) g.tag = make_group_tag(g.id);
            auto payload = json_stringify(ws_codec::group_to_json(g), false);
            ::sqlite3_reset(grp_st->get());
            bind_text(grp_st->get(), 1, g.id);
            bind_text(grp_st->get(), 2, g.tag);
            bind_text(grp_st->get(), 3, g.name.empty() ? g.id : g.name);
            bind_text(grp_st->get(), 4, g.mode);
            bind_text(grp_st->get(), 5, g.subscription_id);
            bind_text(grp_st->get(), 6, g.selected_target);
            ::sqlite3_bind_int64(grp_st->get(), 7, static_cast<sqlite3_int64>(i));
            bind_text(grp_st->get(), 8, payload);
            ::sqlite3_bind_int64(grp_st->get(), 9, doc.updated_at_ms);
            if (::sqlite3_step(grp_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert group"));
        }

        auto rs_st = prepare_stmt(
            db,
            "INSERT INTO routing_schemes(id, name, source_subscription_id, default_target, sort_order, payload_json, updated_at) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);");
        if (!rs_st) return std::unexpected(rs_st.error());
        for (std::size_t i = 0; i < doc.routing_schemes.size(); ++i) {
            auto const& r = doc.routing_schemes[i];
            auto payload = json_stringify(ws_codec::routing_scheme_to_json(r), false);
            ::sqlite3_reset(rs_st->get());
            bind_text(rs_st->get(), 1, r.id);
            bind_text(rs_st->get(), 2, r.name.empty() ? r.id : r.name);
            bind_text(rs_st->get(), 3, r.source_subscription_id);
            bind_text(rs_st->get(), 4, r.default_target);
            ::sqlite3_bind_int64(rs_st->get(), 5, static_cast<sqlite3_int64>(i));
            bind_text(rs_st->get(), 6, payload);
            ::sqlite3_bind_int64(rs_st->get(), 7, doc.updated_at_ms);
            if (::sqlite3_step(rs_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert routing_scheme"));
        }

        auto rc_st = prepare_stmt(
            db,
            "INSERT INTO raw_configs(id, name, subscription_id, untrusted, override_dns, sort_order, payload_json, updated_at) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);");
        if (!rc_st) return std::unexpected(rc_st.error());
        for (std::size_t i = 0; i < doc.raw_configs.size(); ++i) {
            auto const& rc = doc.raw_configs[i];
            auto payload = json_stringify(ws_codec::raw_config_to_json(rc), false);
            ::sqlite3_reset(rc_st->get());
            bind_text(rc_st->get(), 1, rc.id);
            bind_text(rc_st->get(), 2, rc.name.empty() ? rc.id : rc.name);
            bind_text(rc_st->get(), 3, rc.subscription_id);
            ::sqlite3_bind_int(rc_st->get(), 4, rc.untrusted ? 1 : 0);
            ::sqlite3_bind_int(rc_st->get(), 5, rc.override_dns ? 1 : 0);
            ::sqlite3_bind_int64(rc_st->get(), 6, static_cast<sqlite3_int64>(i));
            bind_text(rc_st->get(), 7, payload);
            ::sqlite3_bind_int64(rc_st->get(), 8, doc.updated_at_ms);
            if (::sqlite3_step(rc_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "insert raw_config"));
        }

        auto meta_st = prepare_stmt(
            db,
            "INSERT INTO workspace_meta(key, value_json) VALUES(?1, ?2) "
            "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;");
        if (!meta_st) return std::unexpected(meta_st.error());
        auto put_meta = [&](std::string_view k, std::string_view v) -> std::expected<void, std::string> {
            ::sqlite3_reset(meta_st->get());
            bind_text(meta_st->get(), 1, k);
            bind_text(meta_st->get(), 2, v);
            if (::sqlite3_step(meta_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "upsert workspace_meta"));
            return {};
        };

        JsonArray rsets;
        rsets.reserve(doc.rule_sets.size());
        for (auto const& a : doc.rule_sets) rsets.push_back(ws_codec::rule_set_to_json(a));

        if (auto r = put_meta("schema_version", "2"); !r) return r;
        if (auto r = put_meta("sync_revision", std::to_string(doc.revision)); !r) return r;
        if (auto r = put_meta("updated_at_ms", std::to_string(doc.updated_at_ms)); !r) return r;
        if (auto r = put_meta("active_config_mode", json_stringify(JsonValue(doc.active_config_mode), false)); !r) return r;
        if (auto r = put_meta("active_routing_scheme_id", json_stringify(JsonValue(doc.active_routing_scheme_id), false)); !r) return r;
        if (auto r = put_meta("dns", json_stringify(ws_codec::dns_to_json(doc.dns), false)); !r) return r;
        if (auto r = put_meta("rule_sets", json_stringify(JsonValue(std::move(rsets)), false)); !r) return r;
        return {};
    }
}

namespace desktop {
    using namespace db_detail;

    ClientDatabase::Impl::~Impl() {
        if (db) {
            ::sqlite3_close_v2(db);
            db = nullptr;
        }
    }

    ClientDatabase::ClientDatabase(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
    ClientDatabase::~ClientDatabase() = default;
    ClientDatabase::ClientDatabase(ClientDatabase&&) noexcept = default;
    auto ClientDatabase::operator=(ClientDatabase&&) noexcept -> ClientDatabase& = default;

    auto ClientDatabase::path(this ClientDatabase const& self) noexcept -> std::filesystem::path const& {
        static std::filesystem::path const kEmpty{};
        return self.impl_ ? self.impl_->db_path : kEmpty;
    }

    auto ClientDatabase::open(std::filesystem::path const& db_path) -> std::expected<ClientDatabase, std::string> {
        if (db_path.empty()) return std::unexpected("empty sqlite database path");
        std::error_code ec;
        if (!db_path.parent_path().empty()) std::filesystem::create_directories(db_path.parent_path(), ec);
        precreate_private_file(db_path);

        auto impl = std::make_unique<Impl>();
        impl->db_path = db_path;
        auto const utf8 = path_to_utf8(db_path);
        int rc = ::sqlite3_open_v2(
            utf8.c_str(), &impl->db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
        if (rc != SQLITE_OK || !impl->db) {
            return std::unexpected(sqlite_err_msg(impl->db, "sqlite3_open_v2"));
        }
        if (auto pr = exec_sql(impl->db, kPragmasSql); !pr) return std::unexpected(pr.error());

        int cur_ver = 0;
        if (auto st = prepare_stmt(impl->db, "PRAGMA user_version;"); st) {
            if (::sqlite3_step(st->get()) == SQLITE_ROW) cur_ver = ::sqlite3_column_int(st->get(), 0);
        } else {
            return std::unexpected(st.error());
        }
        if (cur_ver == 0) {
            auto obj_count = count_user_schema_objects(impl->db);
            if (!obj_count) return std::unexpected(obj_count.error());
            if (*obj_count != 0) {
                return std::unexpected("corrupt or unversioned client db: user_version=0 with existing schema objects");
            }
            TxGuard tx(impl->db);
            if (auto b = tx.begin(); !b) return std::unexpected(b.error());
            if (auto s = exec_sql(impl->db, kSchemaV2Sql); !s) return std::unexpected(s.error());
            if (auto c = tx.commit(); !c) return std::unexpected(c.error());
        } else if (cur_ver != kClientDbSchemaVersion) {
            return std::unexpected(std::format("unsupported client db user_version {}", cur_ver));
        }
        if (auto v = verify_v2_schema_tables(impl->db); !v) return std::unexpected(v.error());
        ensure_private_db_perms(db_path);
        return ClientDatabase(std::move(impl));
    }

    auto ClientDatabase::user_version(this ClientDatabase& self) -> std::expected<int, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(self.impl_->db, "PRAGMA user_version;");
        if (!st) return std::unexpected(st.error());
        if (::sqlite3_step(st->get()) != SQLITE_ROW) return std::unexpected("failed to read user_version");
        return ::sqlite3_column_int(st->get(), 0);
    }

    auto ClientDatabase::has_workspace_data(this ClientDatabase& self) -> std::expected<bool, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(
            self.impl_->db,
            "SELECT (SELECT COUNT(*) FROM outbounds) + (SELECT COUNT(*) FROM groups) "
            "+ (SELECT COUNT(*) FROM subscriptions) + (SELECT COUNT(*) FROM routing_schemes) "
            "+ (SELECT COUNT(*) FROM raw_configs) + (SELECT COUNT(*) FROM workspace_meta);");
        if (!st) return std::unexpected(st.error());
        if (::sqlite3_step(st->get()) != SQLITE_ROW) return false;
        return ::sqlite3_column_int64(st->get(), 0) > 0;
    }

    auto ClientDatabase::save_workspace(this ClientDatabase& self, WorkspaceDocument const& doc)
        -> std::expected<void, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        TxGuard tx(self.impl_->db);
        if (auto b = tx.begin(); !b) return std::unexpected(b.error());
        if (auto w = write_workspace_v2_rows(self.impl_->db, doc, true); !w) return std::unexpected(w.error());
        auto cr = tx.commit();
        if (cr) ensure_private_db_perms(self.impl_->db_path);
        return cr;
    }

    auto ClientDatabase::load_workspace(this ClientDatabase& self) -> std::expected<WorkspaceDocument, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        TxGuard tx(self.impl_->db);
        if (auto b = tx.begin_deferred(); !b) return std::unexpected(b.error());

        WorkspaceDocument doc{};
        doc.schema_version = 2;
        if (auto st = prepare_stmt(self.impl_->db, "SELECT key, value_json FROM workspace_meta;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                auto k = col_text(st->get(), 0);
                auto v = col_text(st->get(), 1);
                if (k == "sync_revision") {
                    std::int64_t n = 0;
                    auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                    if (ec == std::errc{}) doc.revision = n;
                } else if (k == "updated_at_ms") {
                    std::int64_t n = 0;
                    auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                    if (ec == std::errc{}) doc.updated_at_ms = n;
                } else if (k == "active_config_mode") {
                    if (auto p = json_parse(v); p && std::holds_alternative<std::string>(p->data))
                        doc.active_config_mode = std::get<std::string>(p->data);
                } else if (k == "active_routing_scheme_id") {
                    if (auto p = json_parse(v); p && std::holds_alternative<std::string>(p->data))
                        doc.active_routing_scheme_id = std::get<std::string>(p->data);
                } else if (k == "dns") {
                    if (auto p = json_parse(v); p && p->is_object())
                        doc.dns = ws_codec::dns_from_json(std::get<JsonObject>(p->data));
                } else if (k == "rule_sets") {
                    if (auto p = json_parse(v); p && p->is_array()) {
                        for (auto const& e : std::get<JsonArray>(p->data))
                            if (e.is_object()) doc.rule_sets.push_back(ws_codec::rule_set_from_json(std::get<JsonObject>(e.data)));
                    }
                }
            }
        } else {
            return std::unexpected(st.error());
        }

        if (auto st = prepare_stmt(self.impl_->db, "SELECT payload_json FROM subscriptions ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto p = json_parse(col_text(st->get(), 0)); p && p->is_object())
                    doc.subscriptions.push_back(ws_codec::sub_from_json(std::get<JsonObject>(p->data)));
            }
        } else { return std::unexpected(st.error()); }

        if (auto st = prepare_stmt(
                self.impl_->db,
                "SELECT o.pinned, op.payload_json FROM outbounds o "
                "JOIN outbound_payloads op ON op.outbound_id = o.id ORDER BY o.sort_order ASC, o.id ASC;");
            st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                bool const pinned = ::sqlite3_column_int(st->get(), 0) != 0;
                if (auto p = json_parse(col_text(st->get(), 1)); p && p->is_object()) {
                    auto ob = ws_codec::outbound_from_json(std::get<JsonObject>(p->data));
                    ob.pinned = pinned;
                    doc.outbounds.push_back(std::move(ob));
                }
            }
        } else { return std::unexpected(st.error()); }

        if (auto st = prepare_stmt(self.impl_->db, "SELECT selected_target, payload_json FROM groups ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                auto sel = col_text(st->get(), 0);
                if (auto p = json_parse(col_text(st->get(), 1)); p && p->is_object()) {
                    auto g = ws_codec::group_from_json(std::get<JsonObject>(p->data));
                    if (!sel.empty()) g.selected_target = std::move(sel);
                    doc.groups.push_back(std::move(g));
                }
            }
        } else { return std::unexpected(st.error()); }

        if (auto st = prepare_stmt(self.impl_->db, "SELECT payload_json FROM routing_schemes ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto p = json_parse(col_text(st->get(), 0)); p && p->is_object())
                    doc.routing_schemes.push_back(ws_codec::routing_scheme_from_json(std::get<JsonObject>(p->data)));
            }
        } else { return std::unexpected(st.error()); }

        if (auto st = prepare_stmt(self.impl_->db, "SELECT payload_json FROM raw_configs ORDER BY sort_order ASC, id ASC;"); st) {
            while (::sqlite3_step(st->get()) == SQLITE_ROW) {
                if (auto p = json_parse(col_text(st->get(), 0)); p && p->is_object())
                    doc.raw_configs.push_back(ws_codec::raw_config_from_json(std::get<JsonObject>(p->data)));
            }
        } else { return std::unexpected(st.error()); }

        if (auto c = tx.commit(); !c) return std::unexpected(c.error());
        ensure_workspace_v2_invariants(doc);
        return doc;
    }

    auto ClientDatabase::list_outbound_summaries(
        this ClientDatabase& self, std::string_view subscription_id, std::string_view kind)
        -> std::expected<std::vector<OutboundSummary>, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        std::string sql =
            "SELECT id, tag, name, kind, subscription_id, protocol, server, port, "
            "detour_target, detour_broken, pinned, sort_order, updated_at FROM outbounds";
        std::vector<std::string_view> binds;
        if (!subscription_id.empty() && !kind.empty()) {
            sql += " WHERE subscription_id = ?1 AND kind = ?2";
            binds = {subscription_id, kind};
        } else if (!subscription_id.empty()) {
            sql += " WHERE subscription_id = ?1";
            binds = {subscription_id};
        } else if (!kind.empty()) {
            sql += " WHERE kind = ?1";
            binds = {kind};
        }
        sql += " ORDER BY pinned DESC, sort_order ASC, id ASC;";
        auto st = prepare_stmt(self.impl_->db, sql.c_str());
        if (!st) return std::unexpected(st.error());
        for (std::size_t i = 0; i < binds.size(); ++i) bind_text(st->get(), static_cast<int>(i + 1), binds[i]);
        std::vector<OutboundSummary> out;
        int rc = SQLITE_OK;
        while ((rc = ::sqlite3_step(st->get())) == SQLITE_ROW) {
            out.push_back({
                col_text(st->get(), 0), col_text(st->get(), 1), col_text(st->get(), 2), col_text(st->get(), 3),
                col_text(st->get(), 4), col_text(st->get(), 5), col_text(st->get(), 6),
                ::sqlite3_column_int64(st->get(), 7), col_text(st->get(), 8),
                ::sqlite3_column_int(st->get(), 9) != 0, ::sqlite3_column_int(st->get(), 10) != 0,
                ::sqlite3_column_int64(st->get(), 11), ::sqlite3_column_int64(st->get(), 12),
            });
        }
        if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(self.impl_->db, "list_outbound_summaries"));
        return out;
    }

    auto ClientDatabase::load_outbound_payload(this ClientDatabase& self, std::string_view outbound_id)
        -> std::expected<std::optional<OutboundItem>, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(self.impl_->db, "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?1;");
        if (!st) return std::unexpected(st.error());
        bind_text(st->get(), 1, outbound_id);
        int rc = ::sqlite3_step(st->get());
        if (rc == SQLITE_DONE) return std::nullopt;
        if (rc != SQLITE_ROW) return std::unexpected(sqlite_err_msg(self.impl_->db, "load_outbound_payload"));
        auto parsed = json_parse(col_text(st->get(), 0));
        if (!parsed || !parsed->is_object()) return std::unexpected("corrupt outbound payload JSON");
        return ws_codec::outbound_from_json(std::get<JsonObject>(parsed->data));
    }

    auto ClientDatabase::delete_outbound(this ClientDatabase& self, std::string_view outbound_id)
        -> std::expected<bool, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(self.impl_->db, "DELETE FROM outbounds WHERE id = ?1;");
        if (!st) return std::unexpected(st.error());
        bind_text(st->get(), 1, outbound_id);
        if (::sqlite3_step(st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(self.impl_->db, "delete_outbound"));
        return ::sqlite3_changes(self.impl_->db) > 0;
    }

    auto ClientDatabase::set_outbound_pinned(this ClientDatabase& self, std::string_view outbound_id, bool pinned)
        -> std::expected<void, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(self.impl_->db, "UPDATE outbounds SET pinned = ?1 WHERE id = ?2;");
        if (!st) return std::unexpected(st.error());
        ::sqlite3_bind_int(st->get(), 1, pinned ? 1 : 0);
        bind_text(st->get(), 2, outbound_id);
        if (::sqlite3_step(st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(self.impl_->db, "set_outbound_pinned"));
        return {};
    }

    auto ClientDatabase::count_outbound_payloads(this ClientDatabase& self) -> std::expected<std::int64_t, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        auto st = prepare_stmt(self.impl_->db, "SELECT COUNT(*) FROM outbound_payloads;");
        if (!st) return std::unexpected(st.error());
        if (::sqlite3_step(st->get()) != SQLITE_ROW) return std::unexpected(sqlite_err_msg(self.impl_->db, "count_outbound_payloads"));
        return ::sqlite3_column_int64(st->get(), 0);
    }

    auto ClientDatabase::update_group_selected_target(
        this ClientDatabase& self, std::string_view group_id_or_tag, std::string_view selected_target)
        -> std::expected<bool, std::string> {
        if (!self.impl_ || !self.impl_->db) return std::unexpected("sqlite database is closed");
        std::scoped_lock lk(self.impl_->mu);
        TxGuard tx(self.impl_->db);
        if (auto b = tx.begin(); !b) return std::unexpected(b.error());
        auto rd = prepare_stmt(self.impl_->db, "SELECT id, payload_json FROM groups WHERE id = ?1 OR tag = ?1 LIMIT 1;");
        if (!rd) return std::unexpected(rd.error());
        bind_text(rd->get(), 1, group_id_or_tag);
        if (::sqlite3_step(rd->get()) != SQLITE_ROW) {
            (void)tx.commit();
            return false;
        }
        auto gid = col_text(rd->get(), 0);
        auto raw_payload = col_text(rd->get(), 1);
        std::string updated_payload = raw_payload;
        if (auto p = json_parse(raw_payload); p && p->is_object()) {
            auto g = ws_codec::group_from_json(std::get<JsonObject>(p->data));
            g.selected_target = std::string(selected_target);
            updated_payload = json_stringify(ws_codec::group_to_json(g), false);
        }
        auto up = prepare_stmt(self.impl_->db, "UPDATE groups SET selected_target = ?1, payload_json = ?2 WHERE id = ?3;");
        if (!up) return std::unexpected(up.error());
        bind_text(up->get(), 1, selected_target);
        bind_text(up->get(), 2, updated_payload);
        bind_text(up->get(), 3, gid);
        if (::sqlite3_step(up->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(self.impl_->db, "update_group_selected_target"));
        if (auto c = tx.commit(); !c) return std::unexpected(c.error());
        return true;
    }
}
