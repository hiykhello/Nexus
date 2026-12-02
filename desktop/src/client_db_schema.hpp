// SQLite 3 WAL Schema v2 DDL, RAII wrappers, and POSIX 0600 permission helpers for desktop/src/client_db*.
#pragma once

namespace desktop::db_detail {
    inline constexpr int kClientDbSchemaVersion = 2;

    inline constexpr char const* kPragmasSql =
        "PRAGMA journal_mode = WAL;"
        "PRAGMA synchronous = NORMAL;"
        "PRAGMA foreign_keys = ON;"
        "PRAGMA busy_timeout = 5000;"
        "PRAGMA temp_store = MEMORY;"
        "PRAGMA mmap_size = 0;"
        "PRAGMA cache_size = -2000;";

    inline constexpr char const* kSchemaV2Sql = R"SQL(
CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'node_list',
    full_config_mode TEXT NOT NULL DEFAULT 'imported_graph',
    default_detour_target TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbounds (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'protocol',
    subscription_id TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    detour_target TEXT NOT NULL DEFAULT '',
    detour_broken INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_outbounds_sub_order ON outbounds(subscription_id, sort_order);
CREATE INDEX IF NOT EXISTS idx_outbounds_tag ON outbounds(tag);
CREATE INDEX IF NOT EXISTS idx_outbounds_protocol ON outbounds(protocol);
CREATE INDEX IF NOT EXISTS idx_outbounds_pinned ON outbounds(pinned);

CREATE TABLE IF NOT EXISTS outbound_payloads (
    outbound_id TEXT PRIMARY KEY REFERENCES outbounds(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'selector',
    subscription_id TEXT NOT NULL DEFAULT '',
    selected_target TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_groups_sort ON groups(sort_order);

CREATE TABLE IF NOT EXISTS routing_schemes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_subscription_id TEXT NOT NULL DEFAULT '',
    default_target TEXT NOT NULL DEFAULT 'grp_proxy',
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS raw_configs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subscription_id TEXT NOT NULL DEFAULT '',
    untrusted INTEGER NOT NULL DEFAULT 0,
    override_dns INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_telemetry (
    outbound_id TEXT PRIMARY KEY,
    latency_ms INTEGER NOT NULL DEFAULT -1,
    ewma_ms INTEGER NOT NULL DEFAULT -1,
    status_code INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT '',
    tested_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS traffic_ledger (
    bucket_hour INTEGER NOT NULL,
    outbound_id TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, outbound_id)
);

CREATE TABLE IF NOT EXISTS host_kv (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

PRAGMA user_version = 2;
)SQL";

    namespace {
    struct StmtGuard {
        sqlite3_stmt* stmt = nullptr;
        StmtGuard() = default;
        explicit StmtGuard(sqlite3_stmt* s) noexcept : stmt(s) {}
        ~StmtGuard() { if (stmt) ::sqlite3_finalize(stmt); }
        StmtGuard(StmtGuard const&) = delete;
        auto operator=(StmtGuard const&) -> StmtGuard& = delete;
        StmtGuard(StmtGuard&& o) noexcept : stmt(o.stmt) { o.stmt = nullptr; }
        auto operator=(StmtGuard&& o) noexcept -> StmtGuard& {
            if (this != &o) {
                if (stmt) ::sqlite3_finalize(stmt);
                stmt = o.stmt;
                o.stmt = nullptr;
            }
            return *this;
        }
        [[nodiscard]] auto get() const noexcept -> sqlite3_stmt* { return stmt; }
    };

    inline auto path_to_utf8(std::filesystem::path const& p) -> std::string {
        auto u8 = p.u8string();
        return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
    }

    inline auto ensure_private_db_perms(std::filesystem::path const& db_path) noexcept -> void {
#ifndef _WIN32
        (void)::chmod(db_path.c_str(), 0600);
        auto wal = db_path; wal += "-wal";
        (void)::chmod(wal.c_str(), 0600);
        auto shm = db_path; shm += "-shm";
        (void)::chmod(shm.c_str(), 0600);
#else
        (void)db_path;
#endif
    }

    inline auto precreate_private_file(std::filesystem::path const& db_path) noexcept -> void {
#ifndef _WIN32
        int fd = ::open(db_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            (void)::fchmod(fd, 0600);
            ::close(fd);
        } else if (errno == EEXIST) {
            (void)::chmod(db_path.c_str(), 0600);
        }
#else
        (void)db_path;
#endif
    }

    inline auto sqlite_err_msg(sqlite3* db, std::string_view ctx) -> std::string {
        char const* msg = db ? ::sqlite3_errmsg(db) : "null sqlite3 handle";
        return std::format("{}: {}", ctx, msg ? msg : "unknown error");
    }

    inline auto exec_sql(sqlite3* db, char const* sql) -> std::expected<void, std::string> {
        char* err = nullptr;
        int rc = ::sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? std::string(err) : sqlite_err_msg(db, "sqlite3_exec");
            if (err) ::sqlite3_free(err);
            return std::unexpected(std::move(msg));
        }
        return {};
    }

    inline auto prepare_stmt(sqlite3* db, char const* sql) -> std::expected<StmtGuard, std::string> {
        sqlite3_stmt* raw = nullptr;
        int rc = ::sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
        if (rc != SQLITE_OK || !raw) {
            if (raw) ::sqlite3_finalize(raw);
            return std::unexpected(sqlite_err_msg(db, "sqlite3_prepare_v2"));
        }
        return StmtGuard{raw};
    }

    inline auto bind_text(sqlite3_stmt* s, int idx, std::string_view sv) noexcept -> int {
        return ::sqlite3_bind_text(s, idx, sv.data() ? sv.data() : "", static_cast<int>(sv.size()), SQLITE_TRANSIENT);
    }

    inline auto col_text(sqlite3_stmt* s, int col) -> std::string {
        auto const* ptr = reinterpret_cast<char const*>(::sqlite3_column_text(s, col));
        int const len = ::sqlite3_column_bytes(s, col);
        if (!ptr || len <= 0) return {};
        return std::string(ptr, static_cast<std::size_t>(len));
    }

    struct TxGuard {
        sqlite3* db = nullptr;
        bool active = false;
        explicit TxGuard(sqlite3* d) : db(d) {}
        auto begin() -> std::expected<void, std::string> {
            auto r = exec_sql(db, "BEGIN IMMEDIATE;");
            if (r) active = true;
            return r;
        }
        auto begin_deferred() -> std::expected<void, std::string> {
            auto r = exec_sql(db, "BEGIN DEFERRED;");
            if (r) active = true;
            return r;
        }
        auto commit() -> std::expected<void, std::string> {
            if (!active) return {};
            auto r = exec_sql(db, "COMMIT;");
            if (r) active = false;
            return r;
        }
        ~TxGuard() {
            if (active && db) (void)exec_sql(db, "ROLLBACK;");
        }
    };
    inline auto count_user_schema_objects(sqlite3* db) -> std::expected<std::int64_t, std::string> {
        auto st = prepare_stmt(db, "SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%';");
        if (!st) return std::unexpected(st.error());
        if (::sqlite3_step(st->get()) != SQLITE_ROW) return std::unexpected(sqlite_err_msg(db, "sqlite_master count"));
        return ::sqlite3_column_int64(st->get(), 0);
    }

    inline auto verify_v2_schema_tables(sqlite3* db) -> std::expected<void, std::string> {
        static constexpr std::array<std::string_view, 10> kRequiredTables{
            "subscriptions", "outbounds", "outbound_payloads", "groups", "routing_schemes",
            "raw_configs", "workspace_meta", "node_telemetry", "traffic_ledger", "host_kv",
        };
        auto st = prepare_stmt(db, "SELECT name FROM sqlite_master WHERE type = 'table';");
        if (!st) return std::unexpected(st.error());
        std::unordered_set<std::string> existing;
        int rc = SQLITE_OK;
        while ((rc = ::sqlite3_step(st->get())) == SQLITE_ROW) existing.insert(col_text(st->get(), 0));
        if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "verify_v2_schema_tables"));
        for (auto const req : kRequiredTables) {
            if (!existing.contains(std::string(req))) {
                return std::unexpected(std::format("corrupt client db v2 schema: missing table '{}'", req));
            }
        }
        return {};
    }

    }

    auto write_workspace_v2_rows(sqlite3* db, WorkspaceDocument const& doc, bool preserve_existing_pins)
        -> std::expected<void, std::string>;
}

namespace desktop {
    struct ClientDatabase::Impl {
        std::filesystem::path db_path;
        sqlite3* db = nullptr;
        std::mutex mu;
        ~Impl();
    };
}
