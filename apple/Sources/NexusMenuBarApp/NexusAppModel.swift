#if os(macOS) || os(iOS)
import Foundation
import Observation
import NexusCoreBridge
import NexusSharedUI

@MainActor
@Observable
final class NexusAppModel {
    static let compactMobileTabs: [AppSection] = AppSection.allCases

    static var appVersionLabel: String {
        if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !version.isEmpty {
            return "v\(version)"
        }
        return "v2.0"
    }

    var selectedSection: AppSection = .overview
    var proxiesSubtab: ProxiesSubtab = .groups
    var routingSubtab: RoutingSubtab = .schemes
    var trafficSubtab: TrafficSubtab = .connections
    var pendingSearchFocusSection: AppSection?
    var searchFocusTrigger: Int = 0
    var pendingRuleDraftDomain: String?
    var themePreset: NexusThemePreset = .system
    var showCommandPalette = false
    var commandPaletteInitialQuery = ""
    var isRunning = false
    var outboundMode = "rule"
    #if os(iOS)
    var backend: AppleTunnelBackend = .networkExtension
    #else
    var backend: AppleTunnelBackend = .launchDaemonUtun
    #endif
    @ObservationIgnored var _storedTunElevationMode: TunElevationMode = .persistentDaemon
    var tunElevationMode: TunElevationMode {
        get {
            access(keyPath: \.tunElevationMode)
            return _storedTunElevationMode
        }
        set {
            guard !isStorageBlocked else {
                actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
                return
            }
            guard newValue != _storedTunElevationMode else { return }
            elevationSaveGeneration &+= 1
            withMutation(keyPath: \.tunElevationMode) { _storedTunElevationMode = newValue }
            let db = clientDatabase
            let previous = elevationSaveTask
            elevationSaveTask = Task {
                _ = await previous?.value
                try? await PrivilegedDaemonController.saveElevationMode(newValue, to: db)
            }
        }
    }

    var daemonState: DaemonRegistrationState = .notRegistered
    var loginItemStatus: LoginItemStatus = .unsupported
    var statusSummary = "未连接"
    var storageErrorMessage: String?
    var isStorageBlocked: Bool { storageErrorMessage != nil }
    var actionErrorMessage: String?
    var statusSnapshot = StatusSnapshot()
    var runtimeComponents = RuntimeComponentsSnapshot()
    var statusRestartRequired = false
    var statusRestartReasons: [String] = []
    var statusWorkers: Int = 1
    var statusListeners: Int = 0
    var pendingReloadRestartRequired = false
    var pendingReloadRestartReasons: [String] = []
    var residentMemoryMiB: Double = TunnelMemoryMonitor.currentResidentMemoryMiB()
    var coreMemoryMiB: Double?
    var rxRateBytesPerSec: Double = 0
    var txRateBytesPerSec: Double = 0
    var rxHistory: [Double] = Array(repeating: 0, count: 24)
    var txHistory: [Double] = Array(repeating: 0, count: 24)
    var sparklineOnsetTracker = SparklineOnsetTracker(capacity: 24)

    var network = AppleNetworkSnapshot(
        interfaceName: nil,
        interfaceIndex: -1,
        isExpensive: false,
        isConstrained: false,
        hasConnectivity: false
    )

    var logLevel = "info"
    var logDomainFilter = "all"
    var logSearch = ""
    var logs: [LogRingEntry] = []
    var isLogStreaming = false
    var isLogPaused = false

    var groups: [OutboundGroupSnapshot] = []
    var probingOutbounds: Set<String> = []
    var lastProbeBanner: String?

    var rules: [RuleMetric] = []
    var dnsResponse: DnsQueryResponse?
    var dnsError: String?
    var isQueryingDns = false
    var cacheActionMessage: String?

    var connections: [ActiveConnectionSnapshot] = []
    var selectedConnectionDetail: ActiveConnectionSnapshot?
    var metrics = MetricsSnapshot()
    var diagnostics = DiagnosticsSnapshot()

    var workspace = WorkspaceDocument()
    var hostConfig = AppleHostConfig()
    var syncConfig = WebDavSyncConfig()
    var syncStatusSummary = "未配置同步"
    var syncConflictSummary: String?
    var controlEndpoint = "http://127.0.0.1:9090"
    var hasStoredBearerToken = false

    let bootstrapConfigDir: URL
    var pathOverrides: ApplePathOverrides
    var resolvedPaths: AppleResolvedPaths
    var storageBreakdown = AppleStorageUsageBreakdown()

    let watcher = NetworkPathWatcher()
    var session: ControlSocketSession
    var httpControl: HttpControlClient
    var activeControlURL: URL
    var activeControlToken: String?
    let keychainStore = KeychainTokenStore()
    var workspaceSecretVault: WorkspaceSecretVault
    var embeddedCoreHooks: EmbeddedCoreHooks?
    var composerBridge: WorkspaceComposerBridge
    let daemonController = PrivilegedDaemonController()
    var clientDatabase: NexusClientDatabase
    var networkGeneration: UInt64 = 0
    var lastSampleUp: UInt64 = 0
    var lastSampleDown: UInt64 = 0
    var lastSampleAt: Date?
    var monitorTask: Task<Void, Never>?
    var wsStreamTask: Task<Void, Never>?
    var statusStreamTask: Task<Void, Never>?
    var connectionsStreamTask: Task<Void, Never>?
    var logStreamTask: Task<Void, Never>?
    var elevationSaveTask: Task<Void, Never>?
    var themeSaveTask: Task<Void, Never>?
    var elevationSaveGeneration: UInt64 = 0
    var themeSaveGeneration: UInt64 = 0
    var isWebSocketActive = false
    var liveStreamGeneration: UInt64 = 0
    var outboundModeTransition = OptimisticTransition(initial: "rule")
    var logLevelGeneration: UInt64 = 0
    var groupSelectionGenerations: [String: UInt64] = [:]
    var groupSelectionTasks: [String: Task<Void, Never>] = [:]
    var rawSelectionReplayTask: Task<Void, Never>?
    var rawSelectionReplayGeneration: UInt64 = 0
    @ObservationIgnored var dnsQueryTask: Task<Void, Never>?
    @ObservationIgnored var dnsQueryGeneration: UInt64 = 0
    @ObservationIgnored var inspectConnectionTask: Task<Void, Never>?
    @ObservationIgnored var inspectConnectionGeneration: UInt64 = 0
    @ObservationIgnored var logsGeneration: UInt64 = 0
    @ObservationIgnored var hasUnreadCrashBanner: Bool = false
    var lastRestoredRawConfigId: String?
    var pendingBackupRestore: WorkspaceBackupRestoreResult?
    var pendingCredentialReentryProfiles: [String] = []

    init(embeddedCoreHooks: EmbeddedCoreHooks? = nil) {
        let bootstrapDir = AppleStoragePaths.bootstrapConfigDirectory()
        let loadedOverrides = AppleStoragePaths.loadOverrides(from: bootstrapDir)
        let paths = AppleStoragePaths.resolve(overrides: loadedOverrides)
        let defaultURL = URL(string: "http://127.0.0.1:9090")!
        let vault = WorkspaceSecretVault.live(
            workspaceID: WorkspaceSecretVault.workspaceID(forDatabaseURL: paths.databaseURL)
        )
        self.bootstrapConfigDir = bootstrapDir
        self.pathOverrides = loadedOverrides
        self.resolvedPaths = paths
        self.workspaceSecretVault = vault
        self.embeddedCoreHooks = embeddedCoreHooks
        self.clientDatabase = NexusClientDatabase(dbURL: paths.databaseURL, secretVault: vault)
        self.composerBridge = Self.makeComposerBridge(paths: paths, secretVault: vault, embeddedHooks: embeddedCoreHooks)
        self.session = ControlSocketSession(socketPath: paths.controlSocketPath)
        var initialHost = AppleHostConfig(platform: paths.platform)
        initialHost.applyResolvedPaths(paths)
        self.hostConfig = initialHost
        let savedToken = KeychainTokenStore().loadToken()
        self.hasStoredBearerToken = (savedToken?.isEmpty == false)
        self.activeControlURL = defaultURL
        self.activeControlToken = savedToken
        self.httpControl = HttpControlClient(baseURL: defaultURL, bearerToken: savedToken)
        self.daemonState = daemonController.status()
        self.loginItemStatus = LoginItemManager.currentStatus()
        self.storageBreakdown = AppleStoragePaths.computeStorageBreakdown(paths: paths)
        startNetworkMonitor()
    }

    func triggerSearchFocus() {
        let target: AppSection = selectedSection.supportsSearchFocus ? selectedSection : .routing
        selectedSection = target
        pendingSearchFocusSection = target
        searchFocusTrigger &+= 1
    }

    func consumeSearchFocus(for section: AppSection) {
        if pendingSearchFocusSection == section {
            pendingSearchFocusSection = nil
        }
    }

    func normalizeCompactSelection() {
        selectedSection = CompactTabNormalizer.normalize(
            selected: selectedSection,
            compactTabs: Self.compactMobileTabs,
            fallback: .overview
        )
    }

    func openCommandPalette(initialQuery: String = "") {
        commandPaletteInitialQuery = initialQuery
        showCommandPalette = true
    }

    func closeCommandPalette() {
        showCommandPalette = false
    }

    func recordSparklineOnset(_ label: String) {
        sparklineOnsetTracker.record(label: label, at: max(0, rxHistory.count - 1))
    }

    var sparklineOnsets: [SparklineOnsetMarker] {
        sparklineOnsetTracker.markers
    }

    private var mixedPortSuffix: String {
        if let parsed = AppleTunnelHttpProxyConfig.parseHostPort(hostConfig.desktop.mixedListen) {
            return ":\(parsed.port)"
        }
        return ":7890"
    }

    var transitInboundLabel: String {
        if hostConfig.platform == .iOS { return "TUN" }
        if hostConfig.desktop.enableMixed {
            return hostConfig.desktop.tunHttpProxyEnabled ? "TUN \(mixedPortSuffix)" : mixedPortSuffix
        }
        return "TUN"
    }

    var transitInboundDetail: String {
        guard isRunning else { return "待机" }
        if hostConfig.platform == .iOS { return "\(statusListeners) 监听" }
        return hostConfig.desktop.tunHttpProxyEnabled ? "TUN + 代理" : "\(statusListeners) 监听"
    }

    var miniTransitInboundLabel: String {
        if hostConfig.platform == .iOS { return "TUN" }
        return hostConfig.desktop.enableMixed ? mixedPortSuffix : "TUN"
    }

    var effectiveGroups: [OutboundGroupSnapshot] {
        if !groups.isEmpty { return groups }
        guard workspace.activeRawConfig == nil else { return [] }
        return StandbyGroupsProjection.build(from: workspace)
    }

    var primaryGroup: OutboundGroupSnapshot? {
        let source = effectiveGroups
        return source.first(where: { $0.tag == WorkspaceDocument.canonicalProxyGroupTag }) ?? source.first
    }

    var activeExitDisplayName: String {
        if let active = primaryGroup?.activeDisplayTitle, !active.isEmpty { return active }
        if let raw = workspace.activeRawConfig { return raw.displayName }
        if let selected = workspace.canonicalProxyGroup?.selectedTarget, !selected.isEmpty {
            return workspace.targetDisplayName(for: selected)
        }
        return workspace.targetDisplayName(for: workspace.activeRoutingScheme().defaultTarget)
    }

    var activeHeroBadge: String {
        if workspace.activeRawConfig != nil { return "原始配置" }
        return workspace.activeRoutingScheme().name
    }

    var activeRoutingSchemeName: String {
        workspace.activeRoutingScheme().name
    }

    var activeGroupRttMs: Int64? {
        guard let group = primaryGroup,
              let member = group.members.first(where: { $0.name == group.active })
        else { return nil }
        return GroupLatencySummary.effectiveLatency(member)
    }

    var showDaemonManagementControls: Bool {
        daemonController.shouldShowDaemonControls(for: tunElevationMode, state: daemonState)
    }

    var workspaceSummaryText: String {
        "\(workspace.outbounds.count) 节点 · \(workspace.subscriptions.count) 订阅"
    }

    private func startNetworkMonitor() {
        monitorTask?.cancel()
        let pathWatcher = watcher
        monitorTask = Task { [weak self] in
            for await snap in pathWatcher.updates() {
                guard let self, !Task.isCancelled else { break }
                self.network = snap
                if self.isRunning {
                    self.networkGeneration += 1
                    _ = try? await self.session.notifyNetworkChange(generation: self.networkGeneration)
                    try? await self.httpControl.notifyNetworkChange(generation: self.networkGeneration)
                }
            }
        }
    }
}
#endif
