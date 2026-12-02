import Foundation
import XCTest
@testable import NexusCoreBridge

private actor EdgeMockWebDav {
    var exists = false
    var body = Data()
    var etag = ""
    var getStatusOverride: Int?
    var lastPutIfMatch: String?
    var lastPutIfNoneMatch: String?

    func configure(exists: Bool, body: String = "", etag: String = "", getStatusOverride: Int? = nil) {
        self.exists = exists
        self.body = Data(body.utf8)
        self.etag = etag
        self.getStatusOverride = getStatusOverride
    }

    func handle(_ req: URLRequest) -> (Data, HTTPURLResponse) {
        let url = req.url ?? URL(string: "http://127.0.0.1:8080/")!
        let method = req.httpMethod ?? "GET"
        func respond(_ code: Int, data: Data = Data(), headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
            (data, HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!)
        }

        switch method {
        case "MKCOL":
            return respond(201)
        case "HEAD":
            guard exists else { return respond(404) }
            let hdrs = etag.isEmpty ? [:] : ["ETag": etag]
            return respond(200, headers: hdrs)
        case "GET":
            if let override = getStatusOverride { return respond(override) }
            guard exists else { return respond(404) }
            let hdrs = etag.isEmpty ? [:] : ["ETag": etag]
            return respond(200, data: body, headers: hdrs)
        case "PUT":
            lastPutIfMatch = req.value(forHTTPHeaderField: "If-Match")
            lastPutIfNoneMatch = req.value(forHTTPHeaderField: "If-None-Match")
            if lastPutIfNoneMatch == "*" && exists {
                return respond(412)
            }
            if let m = lastPutIfMatch, (!exists || m != etag) {
                return respond(412)
            }
            exists = true
            body = req.httpBody ?? Data()
            etag = "\"created-etag\""
            return respond(201, headers: ["ETag": etag])
        default:
            return respond(405)
        }
    }
}

final class WorkspaceEdgeCaseTests: XCTestCase {
    private func makeEnvelope(revision: Int64, device: String = "iPad") -> String {
        #"{"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":32768,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"AAAA","nonce_b64":"BBBB","revision":\#(revision),"updated_at_ms":1700000000000,"device_label":"\#(device)","plaintext_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ciphertext_b64":"CCCC"}"#
    }

    func testWebDavFailClosedMetadataIfNoneMatchCreateAndETaglessDivergence() async throws {
        let env7 = makeEnvelope(revision: 7, device: "iPad")
        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            isRunning: { false },
            sealSync: { _, _, _ in
                let esc = env7.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"revision":7,"updated_at_ms":1700000000000,"envelope_sha256":"aa","warnings":[],"errors":[],"envelope_json":"\#(esc)"}"#, "")
            },
            openSync: { _, _ in
                (0, #"{"ok":true,"source_schema_version":2,"revision":7,"updated_at_ms":1700000000000,"device_label":"iPad","warnings":[],"errors":[],"workspace_json":"{\"schema_version\":2,\"revision\":7}"}"#, "")
            }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks)
        let server = EdgeMockWebDav()
        let dav = WebDavSyncClient { req in await server.handle(req) }

        XCTAssertThrowsError(try WebDavSyncClient.resolveRemoteFileURL(config: WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/", remoteFileName: ".")))

        // ETag-less server where remote GET fails MUST fail closed with .conflict.
        await server.configure(exists: true, body: "corrupt-not-json", etag: "", getStatusOverride: 500)
        let staleCfg = WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "", lastSyncedRevision: 5)
        let failClosed = try await dav.pushEncryptedWorkspace(
            workspace: WorkspaceDocument(revision: 6),
            config: staleCfg,
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(failClosed, .conflict(remoteRevision: 0, remoteDevice: "", remoteETag: ""))

        // Remote deleted -> !probe.exists sends If-None-Match: * (NOT If-Match!).
        await server.configure(exists: false)
        let recreatedCfg = WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "\"deleted-old\"", lastSyncedRevision: 5)
        let created = try await dav.pushEncryptedWorkspace(
            workspace: WorkspaceDocument(revision: 6),
            config: recreatedCfg,
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(created, .pushed(revision: 7, etag: "\"created-etag\""))
        let sentIfNoneMatch = await server.lastPutIfNoneMatch
        let sentIfMatch = await server.lastPutIfMatch
        XCTAssertEqual(sentIfNoneMatch, "*")
        XCTAssertNil(sentIfMatch)

        // ETag-less pull 3-way divergence (base=r5, local=r6, remote=r7) MUST report .conflict.
        await server.configure(exists: true, body: env7, etag: "")
        let etaglessPull = try await dav.pullEncryptedWorkspace(
            localWorkspace: WorkspaceDocument(revision: 6),
            config: WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "", lastSyncedRevision: 5),
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(etaglessPull, .conflict(remoteRevision: 7, remoteDevice: "iPad", remoteETag: ""))
    }

    func testComposerBridgeFailClosedOnNonZeroExitCodes() async throws {
        let env = makeEnvelope(revision: 2)
        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            isRunning: { false },
            upgradeWorkspace: { _, _ in (-2, #"{"ok":true,"workspace_json":"{}"}"#, "upgrade rc=-2") },
            refreshSubscription: { _, _, _, _, _ in (-2, #"{"ok":true,"workspace_json":"{}"}"#, "refresh rc=-2") },
            composeRawKdlOverride: { _, _, _, _, _ in (-2, #"{"ok":true,"kdl":""}"#, "raw rc=-2") },
            exportShare: { _, _ in (-2, #"{"ok":true,"uri":"nexus://share/v1/abc","exported_count":1,"warnings":[],"errors":[]}"#, "forced failure") },
            importShare: { _, _, _ in (-2, #"{"ok":false,"imported_ids":[],"warnings":[],"errors":[],"workspace_json":""}"#, "empty errors") },
            sealSync: { _, _, _ in (-1, #"{"ok":true,"revision":1,"updated_at_ms":0,"envelope_sha256":"","warnings":[],"errors":[],"envelope_json":"{}"}"#, "seal rc=-1") },
            openSync: { _, _ in (-1, #"{"ok":true,"revision":1,"updated_at_ms":0,"device_label":"","warnings":[],"errors":[],"workspace_json":"{}"}"#, "open rc=-1") }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks)
        let ws = WorkspaceDocument(outbounds: [WorkspaceOutbound(id: "ob_1", name: "N1", node: WorkspaceNodeConfig(server: "1.1.1.1"))])

        do {
            _ = try await bridge.exportShare(workspace: ws, entityIDs: ["ob_1"])
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.importShare(workspace: ws, uri: "nexus://share/v1/abc")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.upgradeWorkspace(workspaceJSON: "{}")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.refreshSubscription(workspace: ws, subscriptionID: "s1", payload: "")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.composeRawKdlOverride(rawKdl: "", host: AppleHostConfig())
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.sealSync(workspace: ws, passphrase: "pw", deviceLabel: "Mac")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -1)
        }
        do {
            _ = try await bridge.openSync(envelopeJSON: env, passphrase: "pw")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -1)
        }
    }

    func testHostAndTelemetryTolerantDecodeAndUrlSanitization() throws {
        // Minimal iOS v1 & v2 host.json without "desktop" block must decode cleanly and clamp max_emitted_outbounds.
        let minimalIOS = Data(#"{"schema_version":1,"platform":"ios","max_emitted_outbounds":4000}"#.utf8)
        let iosHost = try JSONDecoder().decode(AppleHostConfig.self, from: minimalIOS)
        XCTAssertEqual(iosHost.platform, .iOS)
        XCTAssertEqual(iosHost.schemaVersion, 1)
        XCTAssertEqual(iosHost.workers, 1)
        XCTAssertEqual(iosHost.maxEmittedOutbounds, 1024)

        let v2Mac = Data(#"{"schema_version":2,"platform":"desktop-macos","auto_detect_interface":true,"find_process":true}"#.utf8)
        let macHost = try JSONDecoder().decode(AppleHostConfig.self, from: v2Mac)
        XCTAssertEqual(macHost.schemaVersion, 2)
        XCTAssertTrue(macHost.autoDetectInterface)
        XCTAssertTrue(macHost.findProcess)
        XCTAssertEqual(macHost.maxEmittedOutbounds, 2048)

        // Unsupported host schema_version (> 2) must throw.
        let badHost = Data(#"{"schema_version":3,"platform":"desktop-macos"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(AppleHostConfig.self, from: badHost))

        // Partial legacy telemetry.json using "profiles" decodes tolerantly into v2 outbounds map.
        let partialTel = Data(#"{"active_profile_id":"ob_42","profiles":{"ob_42":{"latency_ms":28}}}"#.utf8)
        let tel = try JSONDecoder().decode(TelemetryDocument.self, from: partialTel)
        XCTAssertEqual(tel.activeProfileId, "ob_42")
        XCTAssertEqual(tel.outboundMode, "rule")
        XCTAssertEqual(tel.outbounds["ob_42"]?.latencyMs, 28)
        XCTAssertEqual(tel.outbounds["ob_42"]?.uploadBytes, 0)

        // "none" transport normalization + unsafe subscription URL filtering on v2 decode.
        XCTAssertEqual(WorkspaceTransportConfig(type: "NONE").type, "")
        let subJSON = """
        {"schema_version":2,"subscriptions":[{"id":"s1","url":"javascript:alert(1)","more_urls":["https://ok.example.com/sub","data:text/plain,evil"],"usage":{"web_page_url":"javascript:x","support_url":"tg://resolve?domain=ok"}}]}
        """
        let subDoc = try WorkspaceDocument.decodeCanonicalJSON(subJSON)
        XCTAssertEqual(subDoc.subscriptions.first?.url, "")
        XCTAssertEqual(subDoc.subscriptions.first?.moreUrls, ["https://ok.example.com/sub"])
        XCTAssertEqual(subDoc.subscriptions.first?.usage.webPageUrl, "")
        XCTAssertEqual(subDoc.subscriptions.first?.usage.supportUrl, "tg://resolve?domain=ok")
    }
}
