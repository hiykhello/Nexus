import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

/// Verifies atomic SQLite `user_version 1 -> 2` migration parity with `src/provider/workspace_upgrade.cpp`:
/// `.v1.bak` (0600), zero revision bump, collision-free tags, shared proxy_chain hop cloning,
/// `prev_profile_id`/`next_profile_id`, `full_custom_kdl`/`full_template`, canonical `grp_proxy`,
/// unmodified `global`/`direct` preset removal, host flag hoisting, telemetry/ledger 1:1 copy, and idempotency.
final class SQLiteV1ToV2MigrationTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-v1-mig-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func execSQL(_ db: OpaquePointer, _ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? "rc=\(rc)"
            sqlite3_free(errMsg)
            XCTFail("SQLite exec failed: \(msg)")
        }
    }

    private func bindAndInsert(_ db: OpaquePointer, sql: String, texts: [String]) throws {
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, sql, -1, &stmt, nil), SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (idx, val) in texts.enumerated() {
            sqlite3_bind_text(stmt, Int32(idx + 1), val, -1, transient)
        }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_DONE)
    }

    private func buildHandCraftedV1Database(at dbURL: URL) throws {
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(dbURL.path, &rawDB, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil), SQLITE_OK)
        let db = try XCTUnwrap(rawDB)
        defer { sqlite3_close_v2(db) }

        try execSQL(db, """
        PRAGMA journal_mode = WAL;
        CREATE TABLE profiles (
            id TEXT PRIMARY KEY NOT NULL,
            remarks TEXT NOT NULL DEFAULT '',
            subscription_id TEXT NOT NULL DEFAULT '',
            is_from_sub INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT 'node',
            protocol TEXT NOT NULL DEFAULT '',
            server TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            sort_order INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE profile_payloads (
            profile_id TEXT PRIMARY KEY NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE subscriptions (
            id TEXT PRIMARY KEY NOT NULL,
            remarks TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE routing_profiles (
            id TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            is_active INTEGER NOT NULL DEFAULT 0,
            sort_order INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE workspace_meta (
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL
        );
        CREATE TABLE node_telemetry (
            profile_id TEXT PRIMARY KEY NOT NULL,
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
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL
        );
        """)

        let profiles: [(id: String, remarks: String, sub: String, kind: String, json: String)] = [
            ("p-entry", "Entry Relay", "", "node", #"{"id":"p-entry","remarks":"Entry Relay","kind":"node","node":{"protocol":"trojan","server":"entry.example.com","port":443,"password":"p1"}}"#),
            ("p-exit-a", "Exit A", "", "node", #"{"id":"p-exit-a","remarks":"Exit A","kind":"node","node":{"protocol":"vless","server":"a.example.com","port":443,"password":"u1"}}"#),
            ("p-exit-b", "Exit B", "", "node", #"{"id":"p-exit-b","remarks":"Exit B","kind":"node","node":{"protocol":"vless","server":"b.example.com","port":443,"password":"u2"}}"#),
            ("p-sub-node", "Sub Node", "sub-1", "node", #"{"id":"p-sub-node","remarks":"Sub Node","subscription_id":"sub-1","is_from_sub":true,"kind":"node","node":{"protocol":"vless","server":"sub.example.com","port":443,"password":"u3"}}"#),
            ("p-next", "Exit Landing", "", "node", #"{"id":"p-next","remarks":"Exit Landing","kind":"node","node":{"protocol":"trojan","server":"land.example.com","port":443,"password":"p2"}}"#),
            ("chain-a", "Chain A", "", "proxy_chain", #"{"id":"chain-a","remarks":"Chain A","kind":"proxy_chain","proxy_chain":{"hop_ids":["p-entry","p-exit-a"]}}"#),
            ("chain-b", "Chain B", "", "proxy_chain", #"{"id":"chain-b","remarks":"Chain B","kind":"proxy_chain","proxy_chain":{"hop_ids":["p-entry","p-exit-b"]}}"#),
            ("grp-user", "Manual Group", "", "policy_group", #"{"id":"grp-user","remarks":"Manual Group","kind":"policy_group","policy_group":{"strategy":"url-test","member_ids":["p-entry","chain-a"],"dynamic_sub_id":"sub-1"}}"#),
            ("raw-custom", "My Raw", "", "full_custom_kdl", #"{"id":"raw-custom","remarks":"My Raw","kind":"full_custom_kdl","full_custom_kdl":"schema-version 1\nrole \"client\"\n"}"#),
        ]
        for (idx, p) in profiles.enumerated() {
            try bindAndInsert(
                db,
                sql: "INSERT INTO profiles (id, remarks, subscription_id, is_from_sub, kind, sort_order) VALUES (?, ?, ?, \(p.sub.isEmpty ? 0 : 1), ?, \(idx));",
                texts: [p.id, p.remarks, p.sub, p.kind]
            )
            try bindAndInsert(
                db,
                sql: "INSERT INTO profile_payloads (profile_id, payload_json) VALUES (?, ?);",
                texts: [p.id, p.json]
            )
        }

        try bindAndInsert(
            db,
            sql: "INSERT INTO subscriptions (id, remarks, url, enabled, updated_at, payload_json) VALUES (?, ?, ?, 1, 1700000000000, ?);",
            texts: [
                "sub-1", "Main Feed", "https://sub.example.com/feed",
                #"{"id":"sub-1","remarks":"Main Feed","url":"https://sub.example.com/feed","prev_profile_id":"p-entry","next_profile_id":"p-next","enabled":true}"#,
            ]
        )

        let routingRows: [(id: String, name: String, active: Int, json: String)] = [
            ("bypass-lan-cn", "绕过局域网与大陆", 1, #"{"id":"bypass-lan-cn","name":"绕过局域网与大陆","is_active":true,"domain_strategy":"as-is","default_outbound":"proxy","auto_detect_interface":true,"find_process":true,"rules":[{"id":"r1","enabled":true,"outbound_tag":"direct","ips":["10.0.0.0/8"]}]}"#),
            ("global", "全局代理", 0, #"{"id":"global","name":"全局代理","is_active":false,"default_outbound":"proxy","rules":[]}"#),
            ("direct", "全局直连", 0, #"{"id":"direct","name":"全局直连","is_active":false,"default_outbound":"direct","rules":[]}"#),
        ]
        for (idx, r) in routingRows.enumerated() {
            try bindAndInsert(
                db,
                sql: "INSERT INTO routing_profiles (id, name, is_active, sort_order, payload_json) VALUES (?, ?, \(r.active), \(idx), ?);",
                texts: [r.id, r.name, r.json]
            )
        }

        let metas: [(String, String)] = [
            ("schema_version", "1"),
            ("sync_revision", "11"),
            ("updated_at_ms", "1700000011000"),
            ("active_routing_id", "\"bypass-lan-cn\""),
            ("dns", #"{"mode":"simple","simple":{"fake_ip_enabled":true,"parallel_query":true,"hosts":{"lan.local":"10.0.0.2"}}}"#),
            ("rule_set_assets", #"[{"tag":"cn","source_type":"local","format":"nxmm","path":"/tmp/cn.nxmm"}]"#),
            ("full_template", #"{"enabled":true,"template_kdl":"schema-version 1\n// template\n"}"#),
        ]
        for (k, v) in metas {
            try bindAndInsert(db, sql: "INSERT INTO workspace_meta (key, value_json) VALUES (?, ?);", texts: [k, v])
        }

        try execSQL(db, """
        INSERT INTO node_telemetry (profile_id, latency_ms, ewma_ms, status_code, state, tested_at)
        VALUES ('p-entry', 32, 35, 204, 'up', 1700000009000);
        INSERT INTO traffic_ledger (bucket_hour, profile_id, upload_bytes, download_bytes)
        VALUES (420000, 'p-entry', 1234, 5678);
        INSERT INTO host_kv (key, value_json)
        VALUES ('telemetry_meta', '{"active_profile_id":"chain-a","outbound_mode":"rule"}');
        PRAGMA user_version = 1;
        """)
    }

    func testAtomicSQLiteV1ToV2MigrationPreservesDataAndCreates0600Backup() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("nexus-client.db")
        try buildHandCraftedV1Database(at: dbURL)

        let db = NexusClientDatabase(dbURL: dbURL)
        let loadedOpt = try await db.loadWorkspace()
        let ws = try XCTUnwrap(loadedOpt)

        // 1. Schema upgraded to v2, backup created at 0600, revision NOT bumped.
        let version = try await db.schemaUserVersion()
        XCTAssertEqual(version, 2)
        XCTAssertEqual(ws.schemaVersion, 2)
        XCTAssertEqual(ws.revision, 11)

        let backupURL = URL(fileURLWithPath: dbURL.path + ".v1.bak")
        XCTAssertTrue(FileManager.default.fileExists(atPath: backupURL.path))
        let bakAttrs = try FileManager.default.attributesOfItem(atPath: backupURL.path)
        XCTAssertEqual((bakAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        // 2. Collision-free tag format: "ob_" + slug(id, 44) + "_" + sha256(id)[:8]
        let entryOb = try XCTUnwrap(ws.outbounds.first(where: { $0.id == "p-entry" }))
        XCTAssertEqual(entryOb.tag, WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: "p-entry"))
        XCTAssertTrue(entryOb.tag.hasPrefix("ob_p-entry_"))

        // 3. Shared proxy_chain hops cloned with chain ID preserved on exit leaf + leaf-only detour_target.
        let chainA = try XCTUnwrap(ws.outbounds.first(where: { $0.id == "chain-a" }))
        let chainB = try XCTUnwrap(ws.outbounds.first(where: { $0.id == "chain-b" }))
        XCTAssertEqual(chainA.detourTarget, "p-entry")
        XCTAssertEqual(chainB.detourTarget, "p-entry")
        XCTAssertEqual(chainA.node.server, "a.example.com")
        XCTAssertEqual(chainB.node.server, "b.example.com")

        // 4. Subscription prev_profile_id -> default_detour_target, next_profile_id -> chained exit outbound.
        let sub = try XCTUnwrap(ws.subscriptions.first(where: { $0.id == "sub-1" }))
        XCTAssertEqual(sub.defaultDetourTarget, "p-entry")
        let chainedSubNode = try XCTUnwrap(ws.outbounds.first(where: { $0.id == "p-sub-node" }))
        XCTAssertEqual(chainedSubNode.node.server, "land.example.com")
        let midHop = try XCTUnwrap(ws.outbounds.first(where: { $0.id == chainedSubNode.detourTarget }))
        XCTAssertEqual(midHop.node.server, "sub.example.com")
        XCTAssertEqual(midHop.detourTarget, "p-entry")

        // 5. full_custom_kdl + full_template -> raw_configs.
        XCTAssertEqual(ws.rawConfigs.count, 2)
        XCTAssertTrue(ws.rawConfigs.contains(where: { $0.id == "raw-custom" }))
        XCTAssertTrue(ws.rawConfigs.contains(where: { $0.id == "raw_full_template" }))

        // 6. Canonical grp_proxy seeded with active_profile_id ("chain-a") + user group preserved.
        let canonical = try XCTUnwrap(ws.groups.first(where: { $0.id == "grp_proxy" }))
        XCTAssertEqual(canonical.tag, "proxy")
        XCTAssertEqual(canonical.filters, [WorkspaceGroupFilter(subscriptionId: "*")])
        XCTAssertEqual(canonical.selectedTarget, "chain-a")
        XCTAssertTrue(ws.groups.contains(where: { $0.id == "grp-user" }))

        // 7. Unmodified global/direct routing presets dropped; custom/default scheme preserved.
        XCTAssertEqual(ws.routingSchemes.map(\.id), ["bypass-lan-cn"])
        XCTAssertEqual(ws.activeRoutingSchemeId, "bypass-lan-cn")
        XCTAssertEqual(ws.routingSchemes[0].defaultTarget, "grp_proxy")

        // 8. auto_detect_interface & find_process hoisted to host_kv["host_config"].
        let host = try await HostConfigStore(rootDirectory: dir, database: db).loadOrInit()
        XCTAssertTrue(host.autoDetectInterface)
        XCTAssertTrue(host.findProcess)

        // 9. node_telemetry & traffic_ledger copied 1:1 to outbound_id.
        let telNodes = try await db.listNodeTelemetry()
        XCTAssertEqual(telNodes.count, 1)
        XCTAssertEqual(telNodes[0].outboundId, "p-entry")
        XCTAssertEqual(telNodes[0].latencyMs, 32)
        let ledger = try await db.queryTrafficLedger(sinceHour: 0, outboundId: "p-entry")
        XCTAssertEqual(ledger, [TrafficLedgerRecord(bucketHour: 420000, outboundId: "p-entry", uploadBytes: 1234, downloadBytes: 5678)])

        // 10. Idempotent reopen does not alter data or bump revision.
        await db.close()
        let reopened = NexusClientDatabase(dbURL: dbURL)
        let secondLoaded = try await reopened.loadWorkspace()
        let secondLoad = try XCTUnwrap(secondLoaded)
        XCTAssertEqual(secondLoad, ws)
        XCTAssertEqual(secondLoad.revision, 11)
    }
}
