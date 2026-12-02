import Foundation
import SQLite3

/// Swift 6 native SQLite 3 (WAL) unified client database implementing cross-platform Schema v2
/// (`user_version = 2`). Initializes fresh v2 schema directly and fails closed on unsupported versions.
public actor NexusClientDatabase {
    public static let schemaVersion: Int32 = 2
    public static let defaultFileName = "nexus-client.db"

    public nonisolated let dbURL: URL
    private let handle = SQLiteHandleBox()

    public init(dbURL: URL) {
        self.dbURL = dbURL
    }

    public init(rootDirectory: URL, fileName: String = NexusClientDatabase.defaultFileName) {
        self.dbURL = rootDirectory.appendingPathComponent(fileName)
    }

    public func close() {
        handle.close()
    }

    public func checkpointAndClose() throws {
        if let db = handle.pointer {
            try SQLiteCore.executeRaw(db, sql: "PRAGMA wal_checkpoint(TRUNCATE);")
        }
        handle.close()
    }

    public func schemaUserVersion() throws -> Int32 {
        let db = try ensureOpen()
        return try SQLiteCore.readInt32Pragma(db, sql: "PRAGMA user_version;")
    }

    public func hasWorkspaceData() throws -> Bool {
        let db = try ensureOpen()
        return try SQLiteCore.hasWorkspaceDataLocked(db)
    }

    public func hasTelemetryData() throws -> Bool {
        let db = try ensureOpen()
        return try SQLiteCore.hasTelemetryDataLocked(db)
    }

    public func loadWorkspace() throws -> WorkspaceDocument? {
        try withReadTransaction { db in
            try SQLiteCore.loadWorkspaceLocked(db)
        }
    }

    public func saveWorkspace(_ doc: WorkspaceDocument) throws {
        try withTransaction { db in
            try SQLiteCore.writeWorkspaceLocked(db, doc: doc)
        }
    }

    /// Atomically persists `doc` only when the workspace tables are still empty.
    public func saveWorkspaceIfEmpty(_ doc: WorkspaceDocument) throws -> WorkspaceDocument {
        try withTransaction { db in
            if let existing = try SQLiteCore.loadWorkspaceLocked(db) {
                return existing
            }
            try SQLiteCore.writeWorkspaceLocked(db, doc: doc)
            return doc
        }
    }

    /// Fast index-only list from `outbounds` without reading `outbound_payloads`.
    public func listOutboundSummaries(
        subscriptionId: String? = nil,
        kind: WorkspaceOutboundKind? = nil
    ) throws -> [OutboundSummaryRecord] {
        let db = try ensureOpen()
        var clauses: [String] = []
        var bindings: [String] = []
        if let subscriptionId {
            clauses.append("subscription_id = ?")
            bindings.append(subscriptionId)
        }
        if let kind {
            clauses.append("kind = ?")
            bindings.append(kind.rawValue)
        }
        let whereClause = clauses.isEmpty ? "" : " WHERE " + clauses.joined(separator: " AND ")
        let sql = """
        SELECT id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, sort_order, pinned, updated_at
        FROM outbounds\(whereClause)
        ORDER BY pinned DESC, sort_order ASC, id ASC;
        """
        let stmt = try SQLiteCore.prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        for (idx, val) in bindings.enumerated() {
            try SQLiteCore.bindText(stmt, index: Int32(idx + 1), value: val)
        }
        var out: [OutboundSummaryRecord] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                out.append(OutboundSummaryRecord(
                    id: SQLiteCore.columnText(stmt, index: 0),
                    tag: SQLiteCore.columnText(stmt, index: 1),
                    name: SQLiteCore.columnText(stmt, index: 2),
                    subscriptionId: SQLiteCore.columnText(stmt, index: 3),
                    kind: WorkspaceOutboundKind.fromWire(SQLiteCore.columnText(stmt, index: 4)),
                    protocolName: SQLiteCore.columnText(stmt, index: 5),
                    server: SQLiteCore.columnText(stmt, index: 6),
                    port: Int(sqlite3_column_int(stmt, 7)),
                    detourTarget: SQLiteCore.columnText(stmt, index: 8),
                    detourBroken: sqlite3_column_int(stmt, 9) != 0,
                    sortOrder: Int(sqlite3_column_int(stmt, 10)),
                    pinned: sqlite3_column_int(stmt, 11) != 0,
                    updatedAt: sqlite3_column_int64(stmt, 12)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
        return out
    }

    public func loadOutboundPayload(id: String) throws -> WorkspaceOutbound? {
        let db = try ensureOpen()
        let stmt = try SQLiteCore.prepare(db, sql: "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;")
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: id)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW {
            return try SQLiteCore.decodeJSON(WorkspaceOutbound.self, from: SQLiteCore.columnText(stmt, index: 0))
        }
        if rc == SQLITE_DONE { return nil }
        throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
    }

    public func deleteOutbound(id: String) throws {
        let db = try ensureOpen()
        let stmt = try SQLiteCore.prepare(db, sql: "DELETE FROM outbounds WHERE id = ?;")
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: id)
        try SQLiteCore.stepDone(db, stmt: stmt)
    }

    /// Persists a 1ms `PUT /v1/groups/{tag}` selection directly into SQLite `groups` without full workspace rewrite.
    /// Returns `true` iff an existing group row was updated.
    @discardableResult
    public func updateGroupSelectedTarget(groupIdOrTag: String, selectedTarget: String) throws -> Bool {
        try withTransaction { db in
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
    /// Returns `true` iff `rawConfigId` exists in `raw_configs` and the selection was written.
    @discardableResult
    public func updateRawConfigGroupSelection(rawConfigId: String, groupTag: String, memberTag: String) throws -> Bool {
        try withTransaction { db in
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
            try SQLiteCore.setHostKVLocked(db, key: key, value: try SQLiteCore.encodeJSON(selections))
            return true
        }
    }

    public func loadTelemetry() throws -> TelemetryDocument {
        try withReadTransaction { db in
            let meta: TelemetryMetaState
            if let raw = try SQLiteCore.getHostKVLocked(db, key: "telemetry_state") {
                meta = (try? SQLiteCore.decodeJSON(TelemetryMetaState.self, from: raw)) ?? TelemetryMetaState()
            } else {
                meta = TelemetryMetaState()
            }
            var outbounds: [String: OutboundTelemetryEntry] = [:]
            for node in try SQLiteCore.listNodeTelemetryLocked(db) {
                outbounds[node.outboundId] = OutboundTelemetryEntry(latencyMs: node.latencyMs, lastTestedMs: node.testedAt)
            }
            let sumStmt = try SQLiteCore.prepare(
                db,
                sql: "SELECT outbound_id, SUM(upload_bytes), SUM(download_bytes) FROM traffic_ledger GROUP BY outbound_id;"
            )
            defer { sqlite3_finalize(sumStmt) }
            while true {
                let rc = sqlite3_step(sumStmt)
                if rc == SQLITE_ROW {
                    let oid = SQLiteCore.columnText(sumStmt, index: 0)
                    var entry = outbounds[oid] ?? OutboundTelemetryEntry()
                    entry.uploadBytes = sqlite3_column_int64(sumStmt, 1)
                    entry.downloadBytes = sqlite3_column_int64(sumStmt, 2)
                    outbounds[oid] = entry
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                }
            }
            return TelemetryDocument(
                activeProfileId: meta.activeProfileId,
                outboundMode: meta.outboundMode,
                unreadUnexpectedCrash: meta.unreadUnexpectedCrash,
                lastCrashTimestampMs: meta.lastCrashTimestampMs,
                lastCrashReason: meta.lastCrashReason,
                outbounds: outbounds
            )
        }
    }

    public func saveTelemetry(_ doc: TelemetryDocument) throws {
        try withTransaction { db in
            try SQLiteCore.saveTelemetryLocked(db, doc: doc)
        }
    }

    public func upsertNodeTelemetry(_ record: NodeTelemetryRecord) throws {
        let db = try ensureOpen()
        let sql = """
        INSERT INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(outbound_id) DO UPDATE SET
            latency_ms = excluded.latency_ms,
            ewma_ms = excluded.ewma_ms,
            status_code = excluded.status_code,
            state = excluded.state,
            tested_at = excluded.tested_at;
        """
        let stmt = try SQLiteCore.prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: record.outboundId)
        try SQLiteCore.bindInt64(stmt, index: 2, value: record.latencyMs)
        try SQLiteCore.bindInt64(stmt, index: 3, value: record.ewmaMs)
        try SQLiteCore.bindInt64(stmt, index: 4, value: Int64(record.statusCode))
        try SQLiteCore.bindText(stmt, index: 5, value: record.state)
        try SQLiteCore.bindInt64(stmt, index: 6, value: record.testedAt)
        try SQLiteCore.stepDone(db, stmt: stmt)
    }

    /// Updates only `latency_ms` and `tested_at` on conflict so `ewma_ms`, `status_code`, and `state` stay intact.
    public func updateNodeLatency(outboundId: String, latencyMs: Int64, testedAt: Int64) throws {
        let db = try ensureOpen()
        let sql = """
        INSERT INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at)
        VALUES (?, ?, -1, 0, '', ?)
        ON CONFLICT(outbound_id) DO UPDATE SET
            latency_ms = excluded.latency_ms,
            tested_at = excluded.tested_at;
        """
        let stmt = try SQLiteCore.prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: outboundId)
        try SQLiteCore.bindInt64(stmt, index: 2, value: latencyMs)
        try SQLiteCore.bindInt64(stmt, index: 3, value: testedAt)
        try SQLiteCore.stepDone(db, stmt: stmt)
    }

    public func listNodeTelemetry() throws -> [NodeTelemetryRecord] {
        let db = try ensureOpen()
        return try SQLiteCore.listNodeTelemetryLocked(db)
    }

    public func recordTrafficDelta(bucketHour: Int64, outboundId: String, uploadBytes: Int64, downloadBytes: Int64) throws {
        let db = try ensureOpen()
        try SQLiteCore.recordTrafficDeltaLocked(
            db,
            bucketHour: bucketHour,
            outboundId: outboundId,
            uploadBytes: max(0, uploadBytes),
            downloadBytes: max(0, downloadBytes)
        )
    }

    public func queryTrafficLedger(sinceHour: Int64 = 0, outboundId: String? = nil) throws -> [TrafficLedgerRecord] {
        let db = try ensureOpen()
        let sql = outboundId == nil
            ? "SELECT bucket_hour, outbound_id, upload_bytes, download_bytes FROM traffic_ledger WHERE bucket_hour >= ? ORDER BY bucket_hour ASC, outbound_id ASC;"
            : "SELECT bucket_hour, outbound_id, upload_bytes, download_bytes FROM traffic_ledger WHERE bucket_hour >= ? AND outbound_id = ? ORDER BY bucket_hour ASC;"
        let stmt = try SQLiteCore.prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindInt64(stmt, index: 1, value: sinceHour)
        if let outboundId { try SQLiteCore.bindText(stmt, index: 2, value: outboundId) }
        var out: [TrafficLedgerRecord] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                out.append(TrafficLedgerRecord(
                    bucketHour: sqlite3_column_int64(stmt, 0),
                    outboundId: SQLiteCore.columnText(stmt, index: 1),
                    uploadBytes: sqlite3_column_int64(stmt, 2),
                    downloadBytes: sqlite3_column_int64(stmt, 3)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
        return out
    }

    public func getHostKV(_ key: String) throws -> String? {
        let db = try ensureOpen()
        return try SQLiteCore.getHostKVLocked(db, key: key)
    }

    public func setHostKV(_ key: String, value: String) throws {
        let db = try ensureOpen()
        try SQLiteCore.setHostKVLocked(db, key: key, value: value)
        SQLiteCore.enforceFilePermissions0600(at: dbURL)
    }

    /// Atomically inserts `key` only when absent and returns the persisted value.
    public func setHostKVIfAbsent(_ key: String, value: String) throws -> String {
        try withTransaction { db in
            if let existing = try SQLiteCore.getHostKVLocked(db, key: key) {
                return existing
            }
            try SQLiteCore.setHostKVLocked(db, key: key, value: value)
            return value
        }
    }

    public func deleteHostKV(_ key: String) throws {
        let db = try ensureOpen()
        let stmt = try SQLiteCore.prepare(db, sql: "DELETE FROM host_kv WHERE key = ?;")
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: key)
        try SQLiteCore.stepDone(db, stmt: stmt)
    }

    public func shrinkMemory() throws {
        let db = try ensureOpen()
        try SQLiteCore.executeRaw(db, sql: "PRAGMA shrink_memory; PRAGMA wal_checkpoint(PASSIVE);")
        SQLiteCore.enforceFilePermissions0600(at: dbURL)
    }

    private func ensureOpen() throws -> OpaquePointer {
        if let ptr = handle.pointer { return ptr }
        let parent = dbURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        SQLiteCore.preCreateRestrictedFile0600(at: dbURL)

        var rawPtr: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(dbURL.path, &rawPtr, flags, nil)
        guard rc == SQLITE_OK, let ptr = rawPtr else {
            let msg = SQLiteCore.lastErrorMessage(rawPtr)
            if let rawPtr { sqlite3_close_v2(rawPtr) }
            throw NexusDatabaseError.sqlite(code: rc, message: msg)
        }
        handle.pointer = ptr
        do {
            try SQLiteCore.executeRaw(ptr, sql: SQLiteSchemaV2.pragmasSQL)
            let currentVersion = try SQLiteCore.readInt32Pragma(ptr, sql: "PRAGMA user_version;")
            if currentVersion == 0 {
                try SQLiteCore.executeRaw(ptr, sql: "BEGIN IMMEDIATE;")
                do {
                    let recheckedVersion = try SQLiteCore.readInt32Pragma(ptr, sql: "PRAGMA user_version;")
                    if recheckedVersion == 0 {
                        let existingObjects = try SQLiteCore.readInt64Scalar(
                            ptr,
                            sql: "SELECT COUNT(*) FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_';"
                        )
                        guard existingObjects == 0 else {
                            throw NexusDatabaseError.corruptSchema(
                                "user_version=0 database already contains \(existingObjects) schema object(s)"
                            )
                        }
                        try SQLiteCore.executeRaw(ptr, sql: SQLiteSchemaV2.freshInstallSQL)
                        try SQLiteCore.executeRaw(ptr, sql: "COMMIT;")
                    } else if recheckedVersion != Self.schemaVersion {
                        throw NexusDatabaseError.unsupportedSchemaVersion(recheckedVersion)
                    } else {
                        try SQLiteCore.executeRaw(ptr, sql: "COMMIT;")
                    }
                } catch {
                    _ = sqlite3_exec(ptr, "ROLLBACK;", nil, nil, nil)
                    throw error
                }
                try Self.verifyV2SchemaTables(ptr)
            } else if currentVersion != Self.schemaVersion {
                throw NexusDatabaseError.unsupportedSchemaVersion(currentVersion)
            } else {
                try Self.verifyV2SchemaTables(ptr)
            }
            SQLiteCore.enforceFilePermissions0600(at: dbURL)
        } catch {
            handle.close()
            throw error
        }
        return ptr
    }

    private static func verifyV2SchemaTables(_ db: OpaquePointer) throws {
        let stmt = try SQLiteCore.prepare(db, sql: "SELECT name FROM sqlite_master WHERE type = 'table';")
        defer { sqlite3_finalize(stmt) }
        var existing: Set<String> = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                existing.insert(SQLiteCore.columnText(stmt, index: 0))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
        let missing = SQLiteSchemaV2.requiredTables.filter { !existing.contains($0) }
        if !missing.isEmpty {
            throw NexusDatabaseError.corruptSchema("missing v2 tables: \(missing.joined(separator: ", "))")
        }
        for spec in SQLiteSchemaV2.requiredColumnsByTable {
            let colStmt = try SQLiteCore.prepare(db, sql: "PRAGMA table_info(\(spec.table));")
            defer { sqlite3_finalize(colStmt) }
            var actualCols: Set<String> = []
            while true {
                let rc = sqlite3_step(colStmt)
                if rc == SQLITE_ROW {
                    actualCols.insert(SQLiteCore.columnText(colStmt, index: 1).lowercased())
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                }
            }
            let missingCols = spec.columns.filter { !actualCols.contains($0) }
            if !missingCols.isEmpty {
                throw NexusDatabaseError.corruptSchema(
                    "table '\(spec.table)' missing column(s): \(missingCols.joined(separator: ", "))"
                )
            }
        }
    }

    private func withReadTransaction<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        let db = try ensureOpen()
        try SQLiteCore.executeRaw(db, sql: "BEGIN DEFERRED;")
        do {
            let result = try body(db)
            try SQLiteCore.executeRaw(db, sql: "COMMIT;")
            return result
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }

    private func withTransaction<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        let db = try ensureOpen()
        try SQLiteCore.executeRaw(db, sql: "BEGIN IMMEDIATE;")
        do {
            let result = try body(db)
            try SQLiteCore.executeRaw(db, sql: "COMMIT;")
            SQLiteCore.enforceFilePermissions0600(at: dbURL)
            return result
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }
}
