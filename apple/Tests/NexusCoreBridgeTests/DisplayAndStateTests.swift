import Foundation
import XCTest
@testable import NexusCoreBridge

final class DisplayAndStateTests: XCTestCase {
    private static func assertSendable<T: Sendable>(_: T.Type) {}

    func testDisplayCopyMapsRawStatesModesInboundsAndErrors() {
        Self.assertSendable(OptimisticTransition<String>.self)

        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("running"), "运行中")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("stopped"), "未连接")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("degraded"), "降级运行")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("error"), "异常")

        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("rule"), "规则")
        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("global"), "全局")
        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("direct"), "直连")

        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "mixed-in", listener: 1), "mixed-in")
        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "", listener: 2), "入站 #2")
        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "", listener: 0), "本地入站")

        let authErr = NexusDisplayCopy.friendlyErrorMessage(HttpControlError.httpStatus(401, "unauthorized"))
        XCTAssertTrue(authErr.contains("钥匙串"))
        XCTAssertFalse(authErr.contains("HTTP 401"))

        let connErr = NexusDisplayCopy.friendlyErrorMessage(URLError(.cannotConnectToHost))
        XCTAssertTrue(connErr.contains("无法连接"))
    }

    func testOptimisticTransitionCommitsAndRollsBackDeterministically() {
        var mode = OptimisticTransition(initial: "rule")
        let (prev, gen1) = mode.begin(to: "global")
        XCTAssertEqual(prev, "rule")
        XCTAssertEqual(gen1, 1)
        XCTAssertEqual(mode.current, "global")
        XCTAssertEqual(mode.pendingFrom, "rule")

        let reverted = mode.rollback(for: gen1)
        XCTAssertEqual(reverted, "rule")
        XCTAssertEqual(mode.current, "rule")
        XCTAssertNil(mode.pendingFrom)

        // Overlapping rapid switches: stale older generation must neither commit nor roll back newer choice,
        // and if the newest also fails, rollback restores the original last-confirmed baseline ("rule").
        let (_, gen2) = mode.begin(to: "global")
        let (baseline3, gen3) = mode.begin(to: "direct")
        XCTAssertEqual(baseline3, "rule")
        XCTAssertEqual(gen3, gen2 + 1)
        XCTAssertNil(mode.rollback(for: gen2))
        XCTAssertFalse(mode.commit("global", for: gen2))
        XCTAssertEqual(mode.current, "direct")
        XCTAssertEqual(mode.rollback(for: gen3), "rule")
        XCTAssertEqual(mode.current, "rule")

        let (_, gen4) = mode.begin(to: "direct")
        XCTAssertTrue(mode.commit("direct", for: gen4))
        XCTAssertEqual(mode.current, "direct")
        XCTAssertNil(mode.pendingFrom)
        XCTAssertEqual(mode.rollback(for: gen4), "direct")
    }

    func testCompactTabNormalizerPreventsUntaggedTabStranding() {
        let compactTabs = ["overview", "proxies", "rulesDns", "connections", "settings"]
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "workspace", compactTabs: compactTabs, fallback: "overview"),
            "overview"
        )
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "logs", compactTabs: compactTabs, fallback: "overview"),
            "overview"
        )
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "connections", compactTabs: compactTabs, fallback: "overview"),
            "connections"
        )
    }

    func testPlatformStatusLabelsContainZeroRawSdkJargon() {
        for backend in AppleTunnelBackend.allCases {
            XCTAssertFalse(backend.displayName.isEmpty)
            XCTAssertFalse(backend.displayName.contains("LaunchDaemon"))
            XCTAssertFalse(backend.displayName.contains("utun"))
        }
        for mode in TunElevationMode.allCases {
            XCTAssertFalse(mode.displayName.contains("LaunchDaemon"))
            XCTAssertFalse(mode.detailText.contains("SMAppService"))
            XCTAssertFalse(mode.detailText.contains("LaunchDaemon"))
        }
        let daemonStates: [DaemonRegistrationState] = [.enabled, .requiresApproval, .notRegistered, .unsupported]
        for state in daemonStates {
            XCTAssertFalse(state.summaryText.contains("LaunchDaemon"))
            XCTAssertFalse(state.summaryText.contains("SMAppService"))
        }
        let loginStatus = LoginItemStatus.unsupported
        XCTAssertFalse(loginStatus.summaryText.contains("SMAppService"))
    }

    func testRuntimeHealthDisplayHelpersEmbeddedRuntimeInfoAndFakeIpv6PoolValidation() async throws {
        Self.assertSendable(EmbeddedRuntimeInfo.self)
        Self.assertSendable(ComponentHealthSnapshot.self)
        Self.assertSendable(RuntimeComponentsSnapshot.self)
        Self.assertSendable(HealthSnapshot.self)
        Self.assertSendable(ReloadOperationResult.self)

        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("listeners"), "监听入站")
        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("tun"), "TUN 隧道")
        XCTAssertTrue(NexusDisplayCopy.restartRequiredSummary(reasons: ["listeners", "dns"]).contains("监听入站"))
        XCTAssertEqual(
            NexusDisplayCopy.componentStatusLabel(name: "入站", health: ComponentHealthSnapshot(state: "running", healthy: true, count: 2)),
            "入站 · 2 活跃"
        )
        XCTAssertEqual(
            NexusDisplayCopy.componentStatusLabel(name: "DNS", health: ComponentHealthSnapshot(state: "degraded", healthy: false)),
            "DNS · degraded"
        )

        // Verify EmbeddedCoreBridge decodes nexus_core_runtime_info_json (dns/tun omit count & detail)
        let hooks = EmbeddedCoreHooks(
            version: { "0.1.0" },
            runArgs: { _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            isRunning: { true },
            runtimeInfoJSON: {
                #"{"version":"0.1.0","os":"darwin","arch":"aarch64","running":true,"protect_fd":false,"tun_bridge":true,"features":"tun-inbound,dns-fakeip","restart_required":true,"restart_reasons":["listeners"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"degraded","healthy":false},"tun":{"state":"running","healthy":true}}}"#
            }
        )
        let bridge = EmbeddedCoreBridge(hooks: hooks)
        let rawInfo = try await bridge.runtimeInfo()
        let info = try XCTUnwrap(rawInfo)
        XCTAssertEqual(info.os, "darwin")
        XCTAssertTrue(info.running)
        XCTAssertTrue(info.restartRequired)
        XCTAssertEqual(info.restartReasons, ["listeners"])
        XCTAssertEqual(info.components.listeners.count, 2)
        XCTAssertFalse(info.components.dns.healthy)
        XCTAssertTrue(info.hasDegradedComponents)

        // Verify FakeIP IPv6 pool validation parity with Core (fc00::/7 /7../96 & RFC 6666 100::/64 /64../96)
        for valid in ["fc00::/18", "fc00::/7", "fd00::/16", "fd12:3456::/96", "100::/64", "0100::/80", "100::/96"] {
            XCTAssertTrue(WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(valid), "Expected valid: \(valid)")
            XCTAssertTrue(WorkspaceComposerBridge.isValidFakeIpv6Pool(valid), "Expected valid via bridge: \(valid)")
        }
        for invalid in ["100::/63", "100::/97", "100::1/64", "100:1::/64", "fc00::/6", "fc00::/97", "fc00::1/18", "2001:db8::/32", "::1/128", "fe80::/64", "ff00::/8"] {
            XCTAssertFalse(WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(invalid), "Expected invalid: \(invalid)")
        }
    }
}
