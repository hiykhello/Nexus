import Foundation
import SQLite3
#if canImport(Darwin)
import Darwin
#endif

/// Atomic, idempotent SQLite `user_version 1 -> 2` migrator matching `Workspace v2` DDL.
/// Checkpoints WAL and writes a `0600` `.v1.bak` backup BEFORE `BEGIN IMMEDIATE`, preserves
/// exact `workspace.revision` (never bumps), clones shared chain hops via leaf `detour_target`,
/// seeds canonical `grp_proxy`, drops unmodified `global`/`direct` presets, and hoists host flags.
internal enum SQLiteV1ToV2Migrator {
    static func backupURL(for dbURL: URL) -> URL {
        URL(fileURLWithPath: dbURL.path + ".v1.bak")
    }

    static func migrate(_ db: OpaquePointer, dbURL: URL) throws {
        // 1. Flush all WAL frames into the main DB file prior to creating .v1.bak.
        try SQLiteCore.executeRaw(db, sql: "PRAGMA wal_checkpoint(TRUNCATE);")

        // 2. Atomic 0600 backup to nexus-client.db.v1.bak (do not clobber an existing pristine v1 backup).
        let bakURL = backupURL(for: dbURL)
        if !FileManager.default.fileExists(atPath: bakURL.path) {
            let dbBytes = try readRegularFileNoFollow(at: dbURL)
            do {
                try WorkspaceStore.atomicWrite0600(data: dbBytes, to: bakURL)
            } catch {
                throw NexusDatabaseError.backupFailed(error.localizedDescription)
            }
        }

        // 3. Exclusive write lock + idempotent version re-check.
        try SQLiteCore.executeRaw(db, sql: "BEGIN IMMEDIATE;")
        do {
            let currentVersion = try SQLiteCore.readInt32Pragma(db, sql: "PRAGMA user_version;")
            if currentVersion == NexusClientDatabase.schemaVersion {
                try SQLiteCore.executeRaw(db, sql: "COMMIT;")
                return
            }
            if currentVersion > NexusClientDatabase.schemaVersion {
                throw NexusDatabaseError.unsupportedSchemaVersion(currentVersion)
            }

            let v1Snapshot = try readV1SnapshotLocked(db)
            let upgrade = WorkspaceV1Upgrader.upgrade(
                v1: v1Snapshot.document,
                activeProfileId: v1Snapshot.activeProfileId,
                pinnedProfileIds: v1Snapshot.pinnedProfileIds
            )

            try SQLiteCore.executeRaw(db, sql: """
            DROP TABLE IF EXISTS profile_payloads;
            DROP TABLE IF EXISTS profiles;
            DROP TABLE IF EXISTS routing_profiles;
            DROP TABLE IF EXISTS subscriptions;
            DROP TABLE IF EXISTS node_telemetry;
            DROP TABLE IF EXISTS traffic_ledger;
            """)
            try SQLiteCore.executeRaw(db, sql: SQLiteSchemaV2.tablesDDL)

            if v1Snapshot.hasWorkspaceData {
                try SQLiteCore.executeRaw(db, sql: "DELETE FROM workspace_meta;")
                try SQLiteCore.writeWorkspaceLocked(db, doc: upgrade.workspace)
            }

            try restoreTelemetryRowsLocked(db, nodes: v1Snapshot.nodeTelemetry, ledger: v1Snapshot.trafficLedger)
            try hoistHostFlagsLocked(
                db,
                autoDetectInterface: upgrade.hostAutoDetectInterface,
                findProcess: upgrade.hostFindProcess
            )

            try SQLiteCore.executeRaw(db, sql: "PRAGMA user_version = 2;")
            try SQLiteCore.executeRaw(db, sql: "COMMIT;")
            SQLiteCore.enforceFilePermissions0600(at: dbURL)
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }

    private struct V1Snapshot {
        let hasWorkspaceData: Bool
        let document: LegacyV1WorkspaceDocument
        let activeProfileId: String
        let pinnedProfileIds: Set<String>
        let nodeTelemetry: [NodeTelemetryRecord]
        let trafficLedger: [TrafficLedgerRecord]
    }

    private static func tableExists(_ db: OpaquePointer, name: String) throws -> Bool {
        let stmt = try SQLiteCore.prepare(db, sql: "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?;")
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: name)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_ROW else {
            throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
        }
        return sqlite3_column_int64(stmt, 0) > 0
    }

    private static func columnExists(_ db: OpaquePointer, table: String, column: String) throws -> Bool {
        let stmt = try SQLiteCore.prepare(db, sql: "PRAGMA table_info(\(table));")
        defer { sqlite3_finalize(stmt) }
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                if SQLiteCore.columnText(stmt, index: 1) == column { return true }
            } else if rc == SQLITE_DONE {
                return false
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
    }

    private static func readV1SnapshotLocked(_ db: OpaquePointer) throws -> V1Snapshot {
        let hasMetaTable = try tableExists(db, name: "workspace_meta")
        let hasProfilesTable = try tableExists(db, name: "profiles")
        let hasPayloadsTable = try tableExists(db, name: "profile_payloads")
        let hasSubsTable = try tableExists(db, name: "subscriptions")
        let hasRoutingsTable = try tableExists(db, name: "routing_profiles")
        let hasNodeTelTable = try tableExists(db, name: "node_telemetry")
        let hasLedgerTable = try tableExists(db, name: "traffic_ledger")
        let hasHostKVTable = try tableExists(db, name: "host_kv")

        let meta = hasMetaTable ? try SQLiteCore.readMetaMap(db) : [:]
        let subsHasSort = hasSubsTable ? try columnExists(db, table: "subscriptions", column: "sort_order") : false
        let subsSQL = subsHasSort
            ? "SELECT payload_json FROM subscriptions ORDER BY sort_order ASC, id ASC;"
            : "SELECT payload_json FROM subscriptions ORDER BY id ASC;"
        let subs: [LegacyV1Subscription] = hasSubsTable
            ? try SQLiteCore.readJSONRows(db, sql: subsSQL) {
                try SQLiteCore.decodeJSON(LegacyV1Subscription.self, from: $0)
            }
            : []

        let profilesHasSort = hasProfilesTable ? try columnExists(db, table: "profiles", column: "sort_order") : false
        let profilesOrder = profilesHasSort ? "ORDER BY p.sort_order ASC, p.id ASC" : "ORDER BY p.id ASC"
        let profiles: [LegacyV1Profile] = (hasProfilesTable && hasPayloadsTable)
            ? try SQLiteCore.readJSONRows(
                db,
                sql: "SELECT pp.payload_json FROM profiles p JOIN profile_payloads pp ON p.id = pp.profile_id \(profilesOrder);"
            ) {
                try SQLiteCore.decodeJSON(LegacyV1Profile.self, from: $0)
            }
            : []

        var pinnedIds = Set<String>()
        let profilesHasPinned = hasProfilesTable ? try columnExists(db, table: "profiles", column: "pinned") : false
        if profilesHasPinned {
            let stmt = try SQLiteCore.prepare(db, sql: "SELECT id FROM profiles WHERE pinned != 0;")
            defer { sqlite3_finalize(stmt) }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_ROW {
                    pinnedIds.insert(SQLiteCore.columnText(stmt, index: 0))
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                }
            }
        }

        let routingsHasSort = hasRoutingsTable ? try columnExists(db, table: "routing_profiles", column: "sort_order") : false
        let routingsSQL = routingsHasSort
            ? "SELECT payload_json FROM routing_profiles ORDER BY sort_order ASC, id ASC;"
            : "SELECT payload_json FROM routing_profiles ORDER BY id ASC;"
        var routings: [LegacyV1RoutingProfile] = hasRoutingsTable
            ? try SQLiteCore.readJSONRows(db, sql: routingsSQL) {
                try SQLiteCore.decodeJSON(LegacyV1RoutingProfile.self, from: $0)
            }
            : []
        if let rawActive = meta["active_routing_id"] {
            let activeId = ((try? SQLiteCore.decodeJSON(String.self, from: rawActive)) ?? rawActive)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !activeId.isEmpty && routings.contains(where: { $0.id == activeId }) {
                for idx in routings.indices {
                    routings[idx].isActive = (routings[idx].id == activeId)
                }
            }
        }

        var activeProfileId = ""
        if hasHostKVTable {
            if let direct = try SQLiteCore.getHostKVLocked(db, key: "active_profile_id") {
                activeProfileId = ((try? SQLiteCore.decodeJSON(String.self, from: direct)) ?? direct)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            }
            for telKey in ["telemetry_state", "telemetry_meta"] where activeProfileId.isEmpty {
                if let telRaw = try SQLiteCore.getHostKVLocked(db, key: telKey),
                   let telMeta = try? SQLiteCore.decodeJSON(TelemetryMetaState.self, from: telRaw) {
                    activeProfileId = telMeta.activeProfileId.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
        }

        var nodeTel: [NodeTelemetryRecord] = []
        if hasNodeTelTable {
            let stmt = try SQLiteCore.prepare(
                db,
                sql: "SELECT profile_id, latency_ms, ewma_ms, status_code, state, tested_at FROM node_telemetry;"
            )
            defer { sqlite3_finalize(stmt) }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_ROW {
                    nodeTel.append(NodeTelemetryRecord(
                        outboundId: SQLiteCore.columnText(stmt, index: 0),
                        latencyMs: sqlite3_column_int64(stmt, 1),
                        ewmaMs: sqlite3_column_int64(stmt, 2),
                        statusCode: Int(sqlite3_column_int(stmt, 3)),
                        state: SQLiteCore.columnText(stmt, index: 4),
                        testedAt: sqlite3_column_int64(stmt, 5)
                    ))
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                }
            }
        }

        var ledger: [TrafficLedgerRecord] = []
        if hasLedgerTable {
            let stmt = try SQLiteCore.prepare(
                db,
                sql: "SELECT bucket_hour, profile_id, upload_bytes, download_bytes FROM traffic_ledger;"
            )
            defer { sqlite3_finalize(stmt) }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_ROW {
                    ledger.append(TrafficLedgerRecord(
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
        }

        let revision = (meta["sync_revision"] ?? meta["revision"]).flatMap(Int64.init) ?? 1
        let updatedAtMs = meta["updated_at_ms"].flatMap(Int64.init) ?? 0
        let dns = try meta["dns"].map { try SQLiteCore.decodeJSON(WorkspaceDnsConfig.self, from: $0) } ?? WorkspaceDnsConfig()
        let assets = try meta["rule_set_assets"].map { try SQLiteCore.decodeJSON([WorkspaceRuleSetAsset].self, from: $0) } ?? []
        let fullTemplate = try meta["full_template"].map { try SQLiteCore.decodeJSON(LegacyV1FullTemplate.self, from: $0) } ?? LegacyV1FullTemplate()

        let hasWorkspaceData = !meta.isEmpty || !profiles.isEmpty || !subs.isEmpty || !routings.isEmpty
        let v1Doc = LegacyV1WorkspaceDocument(
            revision: revision,
            updatedAtMs: updatedAtMs,
            profiles: profiles,
            subscriptions: subs,
            routingProfiles: routings,
            dns: dns,
            ruleSetAssets: assets,
            fullTemplate: fullTemplate
        )
        return V1Snapshot(
            hasWorkspaceData: hasWorkspaceData,
            document: v1Doc,
            activeProfileId: activeProfileId,
            pinnedProfileIds: pinnedIds,
            nodeTelemetry: nodeTel,
            trafficLedger: ledger
        )
    }

    private static func restoreTelemetryRowsLocked(
        _ db: OpaquePointer,
        nodes: [NodeTelemetryRecord],
        ledger: [TrafficLedgerRecord]
    ) throws {
        if !nodes.isEmpty {
            let stmt = try SQLiteCore.prepare(
                db,
                sql: "INSERT INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at) VALUES (?, ?, ?, ?, ?, ?);"
            )
            defer { sqlite3_finalize(stmt) }
            for row in nodes {
                sqlite3_reset(stmt)
                sqlite3_clear_bindings(stmt)
                try SQLiteCore.bindText(stmt, index: 1, value: row.outboundId)
                try SQLiteCore.bindInt64(stmt, index: 2, value: row.latencyMs)
                try SQLiteCore.bindInt64(stmt, index: 3, value: row.ewmaMs)
                try SQLiteCore.bindInt64(stmt, index: 4, value: Int64(row.statusCode))
                try SQLiteCore.bindText(stmt, index: 5, value: row.state)
                try SQLiteCore.bindInt64(stmt, index: 6, value: row.testedAt)
                try SQLiteCore.stepDone(db, stmt: stmt)
            }
        }
        if !ledger.isEmpty {
            let stmt = try SQLiteCore.prepare(
                db,
                sql: "INSERT INTO traffic_ledger(bucket_hour, outbound_id, upload_bytes, download_bytes) VALUES (?, ?, ?, ?);"
            )
            defer { sqlite3_finalize(stmt) }
            for row in ledger {
                sqlite3_reset(stmt)
                sqlite3_clear_bindings(stmt)
                try SQLiteCore.bindInt64(stmt, index: 1, value: row.bucketHour)
                try SQLiteCore.bindText(stmt, index: 2, value: row.outboundId)
                try SQLiteCore.bindInt64(stmt, index: 3, value: row.uploadBytes)
                try SQLiteCore.bindInt64(stmt, index: 4, value: row.downloadBytes)
                try SQLiteCore.stepDone(db, stmt: stmt)
            }
        }
    }

    private static func hoistHostFlagsLocked(
        _ db: OpaquePointer,
        autoDetectInterface: Bool?,
        findProcess: Bool?
    ) throws {
        guard autoDetectInterface != nil || findProcess != nil else { return }
        var host: AppleHostConfig
        if let raw = try SQLiteCore.getHostKVLocked(db, key: HostConfigStore.hostKVKey),
           let decoded = try? SQLiteCore.decodeJSON(AppleHostConfig.self, from: raw) {
            host = decoded
        } else {
            #if os(iOS)
            host = AppleHostConfig(platform: .iOS)
            #else
            host = AppleHostConfig(platform: .desktopMacOS)
            #endif
        }
        if let autoDetect = autoDetectInterface { host.autoDetectInterface = autoDetect }
        if let findProc = findProcess { host.findProcess = findProc }
        host.schemaVersion = AppleHostConfig.currentSchemaVersion
        let json = try host.encodeCanonicalJSON(pretty: false)
        try SQLiteCore.setHostKVLocked(db, key: HostConfigStore.hostKVKey, value: json)
    }

    private static func readRegularFileNoFollow(at url: URL) throws -> Data {
        #if canImport(Darwin)
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            throw NexusDatabaseError.backupFailed("open(\(url.lastPathComponent)) errno=\(errno)")
        }
        defer { _ = Darwin.close(fd) }
        var st = stat()
        guard Darwin.fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw NexusDatabaseError.backupFailed("database path is not a regular file")
        }
        var data = Data()
        data.reserveCapacity(Int(max(0, st.st_size)))
        var buf = [UInt8](repeating: 0, count: 65_536)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            guard n >= 0 else {
                throw NexusDatabaseError.backupFailed("read errno=\(errno)")
            }
            if n == 0 { break }
            data.append(contentsOf: buf[0..<n])
        }
        return data
        #else
        return try Data(contentsOf: url)
        #endif
    }
}
