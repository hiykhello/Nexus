import Foundation
import SQLite3
#if canImport(Darwin)
import Darwin
#endif

/// Telemetry, host-KV, JSON coding, and `0600` file-permission helpers for `SQLiteCore`.
internal extension SQLiteCore {
    static func listNodeTelemetryLocked(_ db: OpaquePointer) throws -> [NodeTelemetryRecord] {
        let stmt = try prepare(
            db,
            sql: "SELECT outbound_id, latency_ms, ewma_ms, status_code, state, tested_at FROM node_telemetry ORDER BY outbound_id ASC;"
        )
        defer { sqlite3_finalize(stmt) }
        var rows: [NodeTelemetryRecord] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                rows.append(NodeTelemetryRecord(
                    outboundId: columnText(stmt, index: 0),
                    latencyMs: sqlite3_column_int64(stmt, 1),
                    ewmaMs: sqlite3_column_int64(stmt, 2),
                    statusCode: Int(sqlite3_column_int(stmt, 3)),
                    state: columnText(stmt, index: 4),
                    testedAt: sqlite3_column_int64(stmt, 5)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
            }
        }
        return rows
    }

    static func saveTelemetryLocked(_ db: OpaquePointer, doc: TelemetryDocument) throws {
        let meta = TelemetryMetaState(
            activeProfileId: doc.activeProfileId,
            outboundMode: doc.outboundMode,
            unreadUnexpectedCrash: doc.unreadUnexpectedCrash,
            lastCrashTimestampMs: doc.lastCrashTimestampMs,
            lastCrashReason: doc.lastCrashReason
        )
        try setHostKVLocked(db, key: "telemetry_state", value: try encodeJSON(meta))
        let upsertSQL = """
        INSERT INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at)
        VALUES (?, ?, -1, 0, '', ?)
        ON CONFLICT(outbound_id) DO UPDATE SET
            latency_ms = excluded.latency_ms,
            tested_at = excluded.tested_at;
        """
        let stmt = try prepare(db, sql: upsertSQL)
        defer { sqlite3_finalize(stmt) }
        let countStmt = try prepare(db, sql: "SELECT COUNT(*) FROM traffic_ledger WHERE outbound_id = ?;")
        defer { sqlite3_finalize(countStmt) }
        for (oid, entry) in doc.outbounds {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
            try bindText(stmt, index: 1, value: oid)
            try bindInt64(stmt, index: 2, value: entry.latencyMs)
            try bindInt64(stmt, index: 3, value: entry.lastTestedMs)
            try stepDone(db, stmt: stmt)
            if entry.uploadBytes > 0 || entry.downloadBytes > 0 {
                sqlite3_reset(countStmt)
                sqlite3_clear_bindings(countStmt)
                try bindText(countStmt, index: 1, value: oid)
                let rc = sqlite3_step(countStmt)
                guard rc == SQLITE_ROW else {
                    throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
                }
                if sqlite3_column_int64(countStmt, 0) == 0 {
                    try recordTrafficDeltaLocked(
                        db,
                        bucketHour: 0,
                        outboundId: oid,
                        uploadBytes: entry.uploadBytes,
                        downloadBytes: entry.downloadBytes
                    )
                }
            }
        }
    }

    static func setHostKVLocked(_ db: OpaquePointer, key: String, value: String) throws {
        let sql = "INSERT INTO host_kv(key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;"
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, index: 1, value: key)
        try bindText(stmt, index: 2, value: value)
        try stepDone(db, stmt: stmt)
    }

    static func recordTrafficDeltaLocked(
        _ db: OpaquePointer,
        bucketHour: Int64,
        outboundId: String,
        uploadBytes: Int64,
        downloadBytes: Int64
    ) throws {
        let sql = """
        INSERT INTO traffic_ledger(bucket_hour, outbound_id, upload_bytes, download_bytes)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(bucket_hour, outbound_id) DO UPDATE SET
            upload_bytes = upload_bytes + excluded.upload_bytes,
            download_bytes = download_bytes + excluded.download_bytes;
        """
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try bindInt64(stmt, index: 1, value: bucketHour)
        try bindText(stmt, index: 2, value: outboundId)
        try bindInt64(stmt, index: 3, value: uploadBytes)
        try bindInt64(stmt, index: 4, value: downloadBytes)
        try stepDone(db, stmt: stmt)
    }

    static func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(value)
        guard let text = String(data: data, encoding: .utf8) else { throw NexusDatabaseError.invalidUTF8 }
        return text
    }

    static func decodeJSON<T: Decodable>(_ type: T.Type, from text: String) throws -> T {
        guard let data = text.data(using: .utf8) else { throw NexusDatabaseError.invalidUTF8 }
        return try JSONDecoder().decode(type, from: data)
    }

    static func decodeMetaString(_ raw: String?) -> String? {
        guard let raw else { return nil }
        return ((try? decodeJSON(String.self, from: raw)) ?? raw).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func preCreateRestrictedFile0600(at url: URL) {
        #if canImport(Darwin)
        let fd = Darwin.open(url.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        if fd >= 0 {
            _ = Darwin.fchmod(fd, mode_t(0o600))
            _ = Darwin.close(fd)
        }
        #endif
    }

    static func enforceFilePermissions0600(at url: URL) {
        let paths = [url.path, url.path + "-wal", url.path + "-shm"]
        #if canImport(Darwin)
        for path in paths where FileManager.default.fileExists(atPath: path) {
            _ = Darwin.chmod(path, mode_t(0o600))
        }
        #else
        for path in paths where FileManager.default.fileExists(atPath: path) {
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        }
        #endif
    }
}
