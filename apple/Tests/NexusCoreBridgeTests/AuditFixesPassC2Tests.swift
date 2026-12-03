import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

private final class CapturedComposeJSONBox: @unchecked Sendable {
    private let lock = NSLock()
    var lastWorkspaceJSON: String = ""

    func set(_ value: String) {
        lock.lock()
        defer { lock.unlock() }
        lastWorkspaceJSON = value
    }

    func get() -> String {
        lock.lock()
        defer { lock.unlock() }
        return lastWorkspaceJSON
    }
}

final class AuditFixesPassC2Tests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-c2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testCH3ExternalCaDirectiveFailsClosed() throws {
        let withExternalCa = """
        client
        dev tun
        proto udp
        remote vpn.corp.example 1194
        ca /etc/openvpn/ca.crt
        """
        XCTAssertThrowsError(try OvpnImportParser.parse(withExternalCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("/etc/openvpn/ca.crt"))
        }

        let withRelativeCa = "client\ndev tun\nremote vpn.corp.example 1194\nca ca.crt\n"
        XCTAssertThrowsError(try OvpnImportParser.parse(withRelativeCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("ca.crt"))
        }

        let withMissingInlineCa = "client\ndev tun\nremote vpn.corp.example 1194\nca [inline]\n"
        XCTAssertThrowsError(try OvpnImportParser.parse(withMissingInlineCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("[inline]"))
        }

        let withValidInlineCa = """
        client
        dev tun
        remote vpn.corp.example 1194
        ca [inline]
        <ca>
        -----BEGIN CERTIFICATE-----
        TESTCA
        -----END CERTIFICATE-----
        </ca>
        """
        let parsed = try OvpnImportParser.parse(withValidInlineCa)
        XCTAssertTrue(parsed.hasInlineCa)
    }

    func testCH7OvpnSecretsStoredInKeychainNotSQLiteAndRedactedInBackup() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing)
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)
        let store = WorkspaceStore(rootDirectory: dir, database: db)

        let ovpnText = """
        client
        dev tun
        proto udp
        remote vpn.corp.example 1194
        <ca>
        -----BEGIN CERTIFICATE-----
        CA_PEM_BODY
        -----END CERTIFICATE-----
        </ca>
        <cert>
        -----BEGIN CERTIFICATE-----
        CLIENT_CERT_BODY
        -----END CERTIFICATE-----
        </cert>
        <key>
        -----BEGIN PRIVATE KEY-----
        SUPER_SECRET_CLIENT_KEY_MATERIAL
        -----END PRIVATE KEY-----
        </key>
        <tls-crypt>
        -----BEGIN OpenVPN Static key V1-----
        SUPER_SECRET_TLS_CRYPT_STATIC_KEY
        -----END OpenVPN Static key V1-----
        </tls-crypt>
        <auth-user-pass>
        alice
        SUPER_SECRET_OVPN_PASSWORD
        </auth-user-pass>
        """

        let imported = try OvpnImportParser.parse(ovpnText, suggestedName: "Corp OVPN", secretVault: vault)
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.tls.clientKeyPem))
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.extra.ovpnStaticKeyPem))
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.password))

        let savedDoc = try await store.upsertManualOutbound(imported.outbound)
        let rawSQLitePayload = try readRawOutboundPayloadFromSQLite(dbURL: db.dbURL, outboundID: imported.outbound.id)
        XCTAssertFalse(rawSQLitePayload.contains("SUPER_SECRET_CLIENT_KEY_MATERIAL"))
        XCTAssertFalse(rawSQLitePayload.contains("SUPER_SECRET_TLS_CRYPT_STATIC_KEY"))
        XCTAssertFalse(rawSQLitePayload.contains("SUPER_SECRET_OVPN_PASSWORD"))
        XCTAssertTrue(rawSQLitePayload.contains(WorkspaceSecretVault.referencePrefix))

        // Composer resolves opaque Keychain references strictly in memory before invoking Core.
        let captured = CapturedComposeJSONBox()
        let hooks = EmbeddedCoreHooks(
            composeWorkspace: { wsJSON, _, _, _ in
                captured.set(wsJSON)
                return (0, #"{"ok":true,"kdl":"schema-version 1\n"}"#, "")
            }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: vault)
        _ = try await bridge.compose(workspace: savedDoc, host: AppleHostConfig(platform: .macOS), secretsDir: dir.path)
        let composedInput = captured.get()
        XCTAssertTrue(composedInput.contains("SUPER_SECRET_CLIENT_KEY_MATERIAL"))
        XCTAssertTrue(composedInput.contains("SUPER_SECRET_TLS_CRYPT_STATIC_KEY"))
        XCTAssertTrue(composedInput.contains("SUPER_SECRET_OVPN_PASSWORD"))

        // Clipboard backup redacts sensitive secrets and Keychain references.
        let redactedJSON = try WorkspaceSecretVault.redactSensitiveSecrets(in: savedDoc).encodeCanonicalJSON(pretty: false)
        XCTAssertFalse(redactedJSON.contains("SUPER_SECRET_CLIENT_KEY_MATERIAL"))
        XCTAssertFalse(redactedJSON.contains("SUPER_SECRET_TLS_CRYPT_STATIC_KEY"))
        XCTAssertFalse(redactedJSON.contains("SUPER_SECRET_OVPN_PASSWORD"))
        XCTAssertFalse(redactedJSON.contains(WorkspaceSecretVault.referencePrefix))
    }

    func testCH8SnellV6AlwaysEncodesSnellVersion() throws {
        let snell6 = WorkspaceOutbound(
            id: "ob_snell6_enc",
            name: "Snell6",
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "sn6.example.com",
                port: 6160,
                password: "psk",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(snellVersion: 6, snellMode: "unshaped", snellUserKey: "ukey")
            )
        )
        let doc = WorkspaceDocument(outbounds: [snell6])
        let json = try doc.encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(json.contains("\"snell_version\":6"), "Snell v6 must explicitly encode snell_version=6")
        XCTAssertTrue(json.contains("\"snell_mode\":\"unshaped\""))
        XCTAssertTrue(json.contains("\"snell_userkey\":\"ukey\""))
    }

    func testCM15PrimaryRemoteFirstAndIPv6Bracketed() throws {
        let ovpn = """
        client
        dev tun
        proto udp
        remote 2001:db8::1 1194 udp
        remote [2001:db8::2] 443 tcp
        remote vpn3.example.com 8443
        """
        let res = try OvpnImportParser.parse(ovpn, suggestedName: "IPv6 VPN")
        XCTAssertEqual(res.outbound.node.server, "2001:db8::1")
        XCTAssertEqual(res.outbound.node.port, 1194)
        XCTAssertEqual(
            res.outbound.node.extra.ovpnRemotes,
            ["[2001:db8::1]:1194/udp", "[2001:db8::2]:443/tcp", "vpn3.example.com:8443"]
        )
    }

    func testCM16SelectionChecksCancellationAndConfigModeInsideTransaction() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: WorkspaceSecretVault(backing: backing))
        let rawCfg = WorkspaceRawConfig(id: "raw_1", name: "Raw", kdl: "schema-version 1\n")
        let doc = WorkspaceDocument(
            activeConfigMode: "workspace",
            groups: [WorkspaceGroup.canonicalProxy(selectedTarget: "ob_initial")],
            rawConfigs: [rawCfg]
        )
        try await db.saveWorkspace(doc)

        // Mismatched expectedConfigMode must NOT commit.
        let wrongMode = try await db.updateGroupSelectedTarget(
            groupIdOrTag: "grp_proxy",
            selectedTarget: "ob_stale",
            expectedConfigMode: "raw_config:raw_1"
        )
        XCTAssertFalse(wrongMode)
        let afterWrong = try await db.loadWorkspace()
        XCTAssertEqual(afterWrong?.canonicalProxyGroup?.selectedTarget, "ob_initial")

        // Cancelled task must NOT commit to SQLite.
        let cancelledTask = Task<Bool, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await db.updateGroupSelectedTarget(
                groupIdOrTag: "grp_proxy",
                selectedTarget: "ob_cancelled",
                expectedConfigMode: "workspace"
            )
        }
        do {
            _ = try await cancelledTask.value
            XCTFail("Cancelled selection task must throw CancellationError")
        } catch is CancellationError {
            // Expected
        }
        let afterCancel = try await db.loadWorkspace()
        XCTAssertEqual(afterCancel?.canonicalProxyGroup?.selectedTarget, "ob_initial")
    }

    func testCM19ReadBoundedFileEnforcesHardCap() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let okFile = dir.appendingPathComponent("ok.ovpn")
        try "client\ndev tun\nremote vpn.example.com 1194\n".write(to: okFile, atomically: true, encoding: .utf8)
        let text = try OvpnImportParser.readBoundedFile(at: okFile, maxBytes: 1024)
        XCTAssertTrue(text.contains("vpn.example.com"))

        let bigFile = dir.appendingPathComponent("huge.ovpn")
        let oversized = Data(repeating: 0x41, count: 4096)
        try oversized.write(to: bigFile)
        XCTAssertThrowsError(try OvpnImportParser.readBoundedFile(at: bigFile, maxBytes: 1024)) { err in
            guard case OvpnImportError.inputTooLarge = err else {
                XCTFail("Expected inputTooLarge, got \(err)")
                return
            }
        }
    }

    private func readRawOutboundPayloadFromSQLite(dbURL: URL, outboundID: String) throws -> String {
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(dbURL.path, &rawDB, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        defer { if let rawDB { sqlite3_close_v2(rawDB) } }
        var stmt: OpaquePointer?
        XCTAssertEqual(
            sqlite3_prepare_v2(rawDB, "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;", -1, &stmt, nil),
            SQLITE_OK
        )
        defer { sqlite3_finalize(stmt) }
        outboundID.withCString { cstr in
            _ = sqlite3_bind_text(stmt, 1, cstr, -1, unsafeBitCast(Int(-1), to: sqlite3_destructor_type.self))
        }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        guard let ptr = sqlite3_column_text(stmt, 0) else { return "" }
        return String(cString: ptr)
    }
}
