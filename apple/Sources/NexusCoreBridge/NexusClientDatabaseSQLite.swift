import Foundation
import SQLite3
#if canImport(Darwin)
import Darwin
#endif

/// Low-level C-interop SQLite 3 binding, execution, JSON coding, and `0600` permission helpers
/// used exclusively by `NexusClientDatabase` (Schema v2).
internal enum SQLiteCore {
    static var sqliteTransient: sqlite3_destructor_type {
        unsafeBitCast(Int(-1), to: sqlite3_destructor_type.self)
    }

    static func prepare(_ db: OpaquePointer, sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let stmt else {
            throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
        }
        return stmt
    }

    static func executeRaw(_ db: OpaquePointer, sql: String) throws {
        var errPtr: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errPtr)
        if rc != SQLITE_OK {
            let msg = errPtr.map { String(cString: $0) } ?? lastErrorMessage(db)
            if let errPtr { sqlite3_free(errPtr) }
            throw NexusDatabaseError.sqlite(code: rc, message: msg)
        }
        if let errPtr { sqlite3_free(errPtr) }
    }

    static func readInt32Pragma(_ db: OpaquePointer, sql: String) throws -> Int32 {
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_ROW else {
            throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
        }
        return sqlite3_column_int(stmt, 0)
    }

    static func readInt64Scalar(_ db: OpaquePointer, sql: String) throws -> Int64 {
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_ROW else {
            throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
        }
        return sqlite3_column_int64(stmt, 0)
    }

    static func bindText(_ stmt: OpaquePointer, index: Int32, value: String) throws {
        let rc = value.withCString { cstr in
            sqlite3_bind_text(stmt, index, cstr, -1, sqliteTransient)
        }
        guard rc == SQLITE_OK else {
            throw NexusDatabaseError.sqlite(code: rc, message: "sqlite3_bind_text(\(index)) failed")
        }
    }

    static func bindInt64(_ stmt: OpaquePointer, index: Int32, value: Int64) throws {
        let rc = sqlite3_bind_int64(stmt, index, value)
        guard rc == SQLITE_OK else {
            throw NexusDatabaseError.sqlite(code: rc, message: "sqlite3_bind_int64(\(index)) failed")
        }
    }

    static func stepDone(_ db: OpaquePointer, stmt: OpaquePointer) throws {
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
        }
    }

    static func columnText(_ stmt: OpaquePointer, index: Int32) -> String {
        guard let ptr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: ptr)
    }

    static func lastErrorMessage(_ db: OpaquePointer?) -> String {
        guard let db, let ptr = sqlite3_errmsg(db) else { return "unknown sqlite3 error" }
        return String(cString: ptr)
    }

    static func hasWorkspaceDataLocked(_ db: OpaquePointer) throws -> Bool {
        let sql = """
        SELECT (SELECT COUNT(*) FROM workspace_meta)
             + (SELECT COUNT(*) FROM outbounds)
             + (SELECT COUNT(*) FROM groups)
             + (SELECT COUNT(*) FROM subscriptions)
             + (SELECT COUNT(*) FROM routing_schemes)
             + (SELECT COUNT(*) FROM raw_configs);
        """
        return try readInt64Scalar(db, sql: sql) > 0
    }

    static func hasTelemetryDataLocked(_ db: OpaquePointer) throws -> Bool {
        let sql = """
        SELECT (SELECT COUNT(*) FROM host_kv WHERE key = 'telemetry_state')
             + (SELECT COUNT(*) FROM node_telemetry)
             + (SELECT COUNT(*) FROM traffic_ledger);
        """
        return try readInt64Scalar(db, sql: sql) > 0
    }

    static func getHostKVLocked(_ db: OpaquePointer, key: String) throws -> String? {
        let stmt = try prepare(db, sql: "SELECT value_json FROM host_kv WHERE key = ?;")
        defer { sqlite3_finalize(stmt) }
        try bindText(stmt, index: 1, value: key)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW { return columnText(stmt, index: 0) }
        if rc == SQLITE_DONE { return nil }
        throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
    }

    static func readMetaMap(_ db: OpaquePointer) throws -> [String: String] {
        let stmt = try prepare(db, sql: "SELECT key, value_json FROM workspace_meta;")
        defer { sqlite3_finalize(stmt) }
        var map: [String: String] = [:]
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                map[columnText(stmt, index: 0)] = columnText(stmt, index: 1)
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
            }
        }
        return map
    }

    static func readJSONRows<T>(_ db: OpaquePointer, sql: String, decode: (String) throws -> T) throws -> [T] {
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        var rows: [T] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                rows.append(try decode(columnText(stmt, index: 0)))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: lastErrorMessage(db))
            }
        }
        return rows
    }

    static func loadWorkspaceLocked(_ db: OpaquePointer) throws -> WorkspaceDocument? {
        guard try hasWorkspaceDataLocked(db) else { return nil }
        let meta = try readMetaMap(db)

        let schemaVer: Int
        if let rawVer = meta["schema_version"] {
            guard let parsedVer = Int(rawVer.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                throw WorkspaceSchemaError.invalidSchemaVersionType
            }
            schemaVer = parsedVer
        } else {
            schemaVer = WorkspaceDocument.currentSchemaVersion
        }
        guard schemaVer == WorkspaceDocument.currentSchemaVersion else {
            throw WorkspaceSchemaError.unsupportedSchemaVersion(schemaVer)
        }
        let revision = (meta["sync_revision"] ?? meta["revision"]).flatMap(Int64.init) ?? 1
        let updatedAtMs = meta["updated_at_ms"].flatMap(Int64.init) ?? 0
        let activeConfigMode = decodeMetaString(meta["active_config_mode"]) ?? "workspace"
        let activeRoutingSchemeId = decodeMetaString(meta["active_routing_scheme_id"]) ?? ""
        let dns = try meta["dns"].map { try decodeJSON(WorkspaceDnsConfig.self, from: $0) } ?? WorkspaceDnsConfig()
        let ruleSets = try (meta["rule_sets"] ?? meta["rule_set_assets"]).map {
            try decodeJSON([WorkspaceRuleSetAsset].self, from: $0)
        } ?? []

        let subs = try readJSONRows(db, sql: "SELECT payload_json FROM subscriptions ORDER BY sort_order ASC, id ASC;") {
            try decodeJSON(WorkspaceSubscriptionItem.self, from: $0)
        }
        let outbounds = try readJSONRows(
            db,
            sql: "SELECT op.payload_json FROM outbounds o JOIN outbound_payloads op ON o.id = op.outbound_id ORDER BY o.sort_order ASC, o.id ASC;"
        ) {
            try decodeJSON(WorkspaceOutbound.self, from: $0)
        }
        let groups = try readJSONRows(db, sql: "SELECT payload_json FROM groups ORDER BY sort_order ASC, id ASC;") {
            try decodeJSON(WorkspaceGroup.self, from: $0)
        }
        let schemes = try readJSONRows(db, sql: "SELECT payload_json FROM routing_schemes ORDER BY sort_order ASC, id ASC;") {
            try decodeJSON(WorkspaceRoutingScheme.self, from: $0)
        }
        let rawConfigs = try readJSONRows(db, sql: "SELECT payload_json FROM raw_configs ORDER BY sort_order ASC, id ASC;") {
            try decodeJSON(WorkspaceRawConfig.self, from: $0)
        }

        return WorkspaceDocument(
            schemaVersion: schemaVer,
            revision: revision,
            updatedAtMs: updatedAtMs,
            activeConfigMode: activeConfigMode,
            activeRoutingSchemeId: activeRoutingSchemeId,
            outbounds: outbounds,
            groups: groups,
            subscriptions: subs,
            routingSchemes: schemes,
            dns: dns,
            ruleSets: ruleSets,
            rawConfigs: rawConfigs
        )
    }

    static func writeWorkspaceLocked(_ db: OpaquePointer, doc: WorkspaceDocument, secretVault: WorkspaceSecretVault? = nil) throws {
        try executeRaw(db, sql: "DELETE FROM subscriptions; DELETE FROM outbounds; DELETE FROM groups; DELETE FROM routing_schemes; DELETE FROM raw_configs;")

        let subStmt = try prepare(
            db,
            sql: "INSERT INTO subscriptions(id, name, kind, url, enabled, default_detour_target, sort_order, payload_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);"
        )
        defer { sqlite3_finalize(subStmt) }
        for (idx, sub) in doc.subscriptions.enumerated() {
            sqlite3_reset(subStmt)
            sqlite3_clear_bindings(subStmt)
            try bindText(subStmt, index: 1, value: sub.id)
            try bindText(subStmt, index: 2, value: sub.name)
            try bindText(subStmt, index: 3, value: sub.kind.rawValue)
            try bindText(subStmt, index: 4, value: sub.url)
            try bindInt64(subStmt, index: 5, value: sub.enabled ? 1 : 0)
            try bindText(subStmt, index: 6, value: sub.defaultDetourTarget)
            try bindInt64(subStmt, index: 7, value: Int64(idx))
            try bindText(subStmt, index: 8, value: try encodeJSON(sub))
            try bindInt64(subStmt, index: 9, value: sub.updatedAtMs)
            try stepDone(db, stmt: subStmt)
        }

        let obStmt = try prepare(
            db,
            sql: """
            INSERT INTO outbounds(id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, pinned, sort_order, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
        )
        defer { sqlite3_finalize(obStmt) }
        let payloadStmt = try prepare(db, sql: "INSERT INTO outbound_payloads(outbound_id, payload_json) VALUES (?, ?);")
        defer { sqlite3_finalize(payloadStmt) }
        for (idx, ob) in doc.outbounds.enumerated() {
            sqlite3_reset(obStmt)
            sqlite3_clear_bindings(obStmt)
            try bindText(obStmt, index: 1, value: ob.id)
            try bindText(obStmt, index: 2, value: ob.tag)
            try bindText(obStmt, index: 3, value: ob.name)
            try bindText(obStmt, index: 4, value: ob.subscriptionId)
            try bindText(obStmt, index: 5, value: ob.kind.rawValue)
            try bindText(obStmt, index: 6, value: ob.kind == .protocol ? ob.node.protocolName : "")
            try bindText(obStmt, index: 7, value: ob.kind == .protocol ? ob.node.server : "")
            try bindInt64(obStmt, index: 8, value: Int64(ob.kind == .protocol ? ob.node.port : 0))
            try bindText(obStmt, index: 9, value: ob.detourTarget)
            try bindInt64(obStmt, index: 10, value: ob.detourBroken ? 1 : 0)
            try bindInt64(obStmt, index: 11, value: ob.pinned ? 1 : 0)
            try bindInt64(obStmt, index: 12, value: Int64(idx))
            try bindInt64(obStmt, index: 13, value: doc.updatedAtMs)
            try stepDone(db, stmt: obStmt)

            sqlite3_reset(payloadStmt)
            sqlite3_clear_bindings(payloadStmt)
            try bindText(payloadStmt, index: 1, value: ob.id)
            let safeOb = try secretVault?.externalizeSecrets(in: ob) ?? ob
            try bindText(payloadStmt, index: 2, value: try encodeJSON(safeOb))
            try stepDone(db, stmt: payloadStmt)
        }

        let grpStmt = try prepare(
            db,
            sql: "INSERT INTO groups(id, tag, name, mode, subscription_id, selected_target, sort_order, payload_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);"
        )
        defer { sqlite3_finalize(grpStmt) }
        for (idx, grp) in doc.groups.enumerated() {
            sqlite3_reset(grpStmt)
            sqlite3_clear_bindings(grpStmt)
            try bindText(grpStmt, index: 1, value: grp.id)
            try bindText(grpStmt, index: 2, value: grp.tag)
            try bindText(grpStmt, index: 3, value: grp.name)
            try bindText(grpStmt, index: 4, value: grp.mode)
            try bindText(grpStmt, index: 5, value: grp.subscriptionId)
            try bindText(grpStmt, index: 6, value: grp.selectedTarget)
            try bindInt64(grpStmt, index: 7, value: Int64(idx))
            try bindText(grpStmt, index: 8, value: try encodeJSON(grp))
            try bindInt64(grpStmt, index: 9, value: doc.updatedAtMs)
            try stepDone(db, stmt: grpStmt)
        }

        let routeStmt = try prepare(
            db,
            sql: "INSERT INTO routing_schemes(id, name, source_subscription_id, default_target, sort_order, payload_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?);"
        )
        defer { sqlite3_finalize(routeStmt) }
        for (idx, scheme) in doc.routingSchemes.enumerated() {
            sqlite3_reset(routeStmt)
            sqlite3_clear_bindings(routeStmt)
            try bindText(routeStmt, index: 1, value: scheme.id)
            try bindText(routeStmt, index: 2, value: scheme.name)
            try bindText(routeStmt, index: 3, value: scheme.sourceSubscriptionId)
            try bindText(routeStmt, index: 4, value: scheme.defaultTarget)
            try bindInt64(routeStmt, index: 5, value: Int64(idx))
            try bindText(routeStmt, index: 6, value: try encodeJSON(scheme))
            try bindInt64(routeStmt, index: 7, value: doc.updatedAtMs)
            try stepDone(db, stmt: routeStmt)
        }

        let rawStmt = try prepare(
            db,
            sql: "INSERT INTO raw_configs(id, name, subscription_id, untrusted, sort_order, payload_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?);"
        )
        defer { sqlite3_finalize(rawStmt) }
        for (idx, rawCfg) in doc.rawConfigs.enumerated() {
            sqlite3_reset(rawStmt)
            sqlite3_clear_bindings(rawStmt)
            try bindText(rawStmt, index: 1, value: rawCfg.id)
            try bindText(rawStmt, index: 2, value: rawCfg.name)
            try bindText(rawStmt, index: 3, value: rawCfg.subscriptionId)
            try bindInt64(rawStmt, index: 4, value: rawCfg.untrusted ? 1 : 0)
            try bindInt64(rawStmt, index: 5, value: Int64(idx))
            try bindText(rawStmt, index: 6, value: try encodeJSON(rawCfg))
            try bindInt64(rawStmt, index: 7, value: doc.updatedAtMs)
            try stepDone(db, stmt: rawStmt)
        }

        let metaEntries: [(String, String)] = [
            ("schema_version", "\(WorkspaceDocument.currentSchemaVersion)"),
            ("sync_revision", "\(max(1, doc.revision))"),
            ("updated_at_ms", "\(max(0, doc.updatedAtMs))"),
            ("active_config_mode", try encodeJSON(doc.activeConfigMode)),
            ("active_routing_scheme_id", try encodeJSON(doc.activeRoutingScheme().id)),
            ("dns", try encodeJSON(doc.dns)),
            ("rule_sets", try encodeJSON(doc.ruleSets)),
        ]
        let metaStmt = try prepare(
            db,
            sql: "INSERT INTO workspace_meta(key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;"
        )
        defer { sqlite3_finalize(metaStmt) }
        for (k, v) in metaEntries {
            sqlite3_reset(metaStmt)
            sqlite3_clear_bindings(metaStmt)
            try bindText(metaStmt, index: 1, value: k)
            try bindText(metaStmt, index: 2, value: v)
            try stepDone(db, stmt: metaStmt)
        }
    }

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

    private static func decodeMetaString(_ raw: String?) -> String? {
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
