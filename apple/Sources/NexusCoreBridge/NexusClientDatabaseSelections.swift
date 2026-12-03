import Foundation
import SQLite3

/// Transaction-guarded group selection persistence for `NexusClientDatabase`.
/// Re-checks `Task.isCancelled` AND `expectedConfigMode` inside the SQLite `BEGIN IMMEDIATE`
/// transaction before committing so cancelled or superseded selection tasks never commit stale rows.
extension NexusClientDatabase {
    /// Persists a 1ms `PUT /v1/groups/{tag}` selection directly into SQLite `groups` without full workspace rewrite.
    /// Returns `true` iff an existing group row was updated and the expected config mode still matched.
    @discardableResult
    public func updateGroupSelectedTarget(
        groupIdOrTag: String,
        selectedTarget: String,
        expectedConfigMode: String? = nil
    ) throws -> Bool {
        try withTransaction(abortIfCancelled: true) { db in
            guard !Task.isCancelled else { throw CancellationError() }
            if let expectedConfigMode {
                let actualMode = try Self.readActiveConfigModeLocked(db)
                guard actualMode == expectedConfigMode else { return false }
            }
            let selectStmt = try SQLiteCore.prepare(
                db,
                sql: "SELECT id, payload_json FROM groups WHERE id = ? OR tag = ? LIMIT 1;"
            )
            defer { sqlite3_finalize(selectStmt) }
            try SQLiteCore.bindText(selectStmt, index: 1, value: groupIdOrTag)
            try SQLiteCore.bindText(selectStmt, index: 2, value: groupIdOrTag)
            let rc = sqlite3_step(selectStmt)
            if rc == SQLITE_DONE { return false }
            guard rc == SQLITE_ROW else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
            let rowId = SQLiteCore.columnText(selectStmt, index: 0)
            var group = try SQLiteCore.decodeJSON(WorkspaceGroup.self, from: SQLiteCore.columnText(selectStmt, index: 1))
            group.selectedTarget = selectedTarget
            let updatedJSON = try SQLiteCore.encodeJSON(group)
            guard !Task.isCancelled else { throw CancellationError() }
            let updateStmt = try SQLiteCore.prepare(
                db,
                sql: "UPDATE groups SET selected_target = ?, payload_json = ? WHERE id = ?;"
            )
            defer { sqlite3_finalize(updateStmt) }
            try SQLiteCore.bindText(updateStmt, index: 1, value: selectedTarget)
            try SQLiteCore.bindText(updateStmt, index: 2, value: updatedJSON)
            try SQLiteCore.bindText(updateStmt, index: 3, value: rowId)
            try SQLiteCore.stepDone(db, stmt: updateStmt)
            return sqlite3_changes(db) > 0
        }
    }

    /// Atomically persists a live selector choice for a raw KDL config under its `raw_configs.id`.
    /// Returns `true` iff `rawConfigId` exists in `raw_configs`, expected config mode matches, and selection was written.
    @discardableResult
    public func updateRawConfigGroupSelection(
        rawConfigId: String,
        groupTag: String,
        memberTag: String,
        expectedConfigMode: String? = nil
    ) throws -> Bool {
        try withTransaction(abortIfCancelled: true) { db in
            guard !Task.isCancelled else { throw CancellationError() }
            if let expectedConfigMode {
                let actualMode = try Self.readActiveConfigModeLocked(db)
                guard actualMode == expectedConfigMode else { return false }
            }
            let checkStmt = try SQLiteCore.prepare(db, sql: "SELECT 1 FROM raw_configs WHERE id = ? LIMIT 1;")
            defer { sqlite3_finalize(checkStmt) }
            try SQLiteCore.bindText(checkStmt, index: 1, value: rawConfigId)
            let rc = sqlite3_step(checkStmt)
            if rc == SQLITE_DONE { return false }
            guard rc == SQLITE_ROW else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
            let key = "raw_config_selections:\(rawConfigId)"
            var selections: [String: String] = [:]
            if let existing = try SQLiteCore.getHostKVLocked(db, key: key) {
                selections = (try? SQLiteCore.decodeJSON([String: String].self, from: existing)) ?? [:]
            }
            selections[groupTag] = memberTag
            guard !Task.isCancelled else { throw CancellationError() }
            try SQLiteCore.setHostKVLocked(db, key: key, value: try SQLiteCore.encodeJSON(selections))
            return true
        }
    }

    /// Computes the effective active config mode inside the SQLite transaction, matching
    /// `WorkspaceDocument.effectiveActiveConfigMode`: an orphaned `raw_config:<missing-id>`
    /// mode normalizes to `"workspace"`.
    private static func readActiveConfigModeLocked(_ db: OpaquePointer) throws -> String {
        let stmt = try SQLiteCore.prepare(
            db,
            sql: "SELECT value_json FROM workspace_meta WHERE key = 'active_config_mode' LIMIT 1;"
        )
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        let rawMode: String
        if rc == SQLITE_ROW {
            let raw = SQLiteCore.columnText(stmt, index: 0)
            rawMode = ((try? SQLiteCore.decodeJSON(String.self, from: raw)) ?? raw)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } else if rc == SQLITE_DONE {
            return "workspace"
        } else {
            throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
        }
        guard rawMode.hasPrefix("raw_config:") else {
            return "workspace"
        }
        let targetId = String(rawMode.dropFirst("raw_config:".count))
        guard !targetId.isEmpty else { return "workspace" }
        let checkStmt = try SQLiteCore.prepare(db, sql: "SELECT 1 FROM raw_configs WHERE id = ? LIMIT 1;")
        defer { sqlite3_finalize(checkStmt) }
        try SQLiteCore.bindText(checkStmt, index: 1, value: targetId)
        let checkRC = sqlite3_step(checkStmt)
        if checkRC == SQLITE_ROW {
            return "raw_config:\(targetId)"
        }
        if checkRC == SQLITE_DONE {
            return "workspace"
        }
        throw NexusDatabaseError.sqlite(code: checkRC, message: SQLiteCore.lastErrorMessage(db))
    }
}
