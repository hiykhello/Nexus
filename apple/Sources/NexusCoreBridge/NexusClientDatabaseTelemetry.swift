import Foundation
import SQLite3

/// Telemetry, traffic ledger, host-KV, and memory-shrink operations for `NexusClientDatabase`.
extension NexusClientDatabase {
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
}
