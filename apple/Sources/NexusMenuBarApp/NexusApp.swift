#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

#if os(macOS)
@MainActor
@main
struct NexusMenuBarApp: App {
    @State private var model = NexusAppModel()

    var body: some Scene {
        MenuBarExtra(
            "Nexus",
            systemImage: model.isRunning ? "network.badge.shield.half.filled" : "network.slash"
        ) {
            MenuBarPopoverView(model: model)
                .nexusTheme(preset: model.themePreset)
        }
        .menuBarExtraStyle(.window)

        Window("Nexus", id: "dashboard") {
            DashboardView(model: model)
                .frame(minWidth: 920, minHeight: 620)
                .nexusTheme(preset: model.themePreset)
        }
        .commands {
            CommandMenu("导航") {
                Button("概览") { model.selectedSection = .overview }
                    .keyboardShortcut("1", modifiers: .command)
                Button("代理") { model.selectedSection = .proxies }
                    .keyboardShortcut("2", modifiers: .command)
                Button("路由") { model.selectedSection = .routing }
                    .keyboardShortcut("3", modifiers: .command)
                Button("流量") { model.selectedSection = .traffic }
                    .keyboardShortcut("4", modifiers: .command)
                Button("设置") { model.selectedSection = .settings }
                    .keyboardShortcut("5", modifiers: .command)
                Divider()
                Button("重载配置") { Task { await model.reloadConfig() } }
                    .keyboardShortcut("r", modifiers: .command)
                Button("快捷命令") { model.openCommandPalette() }
                    .keyboardShortcut("k", modifiers: .command)
                Button("查找") { model.triggerSearchFocus() }
                    .keyboardShortcut("f", modifiers: .command)
            }
        }

        Settings {
            SettingsView(model: model)
                .frame(minWidth: 520, idealWidth: 580, minHeight: 480)
                .nexusTheme(preset: model.themePreset)
        }
    }
}
#elseif os(iOS)
@MainActor
@main
struct NexusMobileApp: App {
    @State private var model = NexusAppModel(embeddedCoreHooks: .embeddedCAPI())

    var body: some Scene {
        WindowGroup {
            AdaptiveMobileRootView(model: model)
                .nexusTheme(preset: model.themePreset)
        }
        .commands {
            CommandMenu("导航") {
                Button("页内查找") { model.triggerSearchFocus() }
                    .keyboardShortcut("f", modifiers: .command)
            }
        }
    }
}

private struct AdaptiveMobileRootView: View {
    @Bindable var model: NexusAppModel
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    private var sidebarSelection: Binding<AppSection?> {
        Binding(
            get: { model.selectedSection },
            set: { if let section = $0 { model.selectedSection = section } }
        )
    }

    var body: some View {
        Group {
            if sizeClass == .regular {
                NavigationSplitView {
                    List(AppSection.allCases, selection: sidebarSelection) { tab in
                        Label(tab.rawValue, systemImage: tab.systemImage).tag(tab)
                    }
                    .navigationTitle("Nexus")
                } detail: {
                    NavigationStack {
                        mobileSectionContainer(model.selectedSection)
                            .navigationTitle(model.selectedSection.rawValue)
                            .toolbar { mobileQuickSearchToolbar }
                    }
                }
            } else {
                TabView(selection: $model.selectedSection) {
                    ForEach(AppSection.allCases) { tab in
                        NavigationStack {
                            mobileSectionContainer(tab)
                                .navigationTitle(tab.rawValue)
                                .toolbar { mobileQuickSearchToolbar }
                        }
                        .tabItem { Label(tab.rawValue, systemImage: tab.systemImage) }
                        .tag(tab)
                    }
                }
            }
        }
        .sheet(isPresented: $model.showCommandPalette) {
            CommandPaletteView(
                initialQuery: model.commandPaletteInitialQuery,
                isRunning: model.isRunning,
                outboundMode: model.outboundMode,
                groups: model.effectiveGroups,
                rules: model.rules,
                quickActions: model.commandPaletteQuickActions(),
                fakeIpV4Pool: model.workspace.dns.simple.fakeIpV4Pool,
                fakeIpV6Pool: model.workspace.dns.simple.fakeIpV6Pool,
                onSelectNode: { g, m in Task { await model.selectMember(group: g, member: m) } },
                onRunAction: { id in model.runCommandPaletteAction(id) },
                onQueryDns: { domain in await model.queryDnsForPalette(domain: domain) },
                onFlushFakeIp: { Task { await model.flushFakeIpCache() } },
                onCreateRule: { domain in model.openCreateRuleForDomain(domain) },
                onDismiss: { model.closeCommandPalette() }
            )
            .nexusTheme(preset: model.themePreset)
        }
        .task {
            await model.refreshStatus()
            await model.refreshGroupsAndMetrics()
            if model.rules.isEmpty { await model.refreshRules() }
        }
    }

    @ToolbarContentBuilder
    private var mobileQuickSearchToolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.openCommandPalette()
            } label: {
                Label("命令", systemImage: "magnifyingglass")
            }
            .keyboardShortcut("k", modifiers: .command)
        }
    }

    @ViewBuilder
    private func mobileSectionContainer(_ tab: AppSection) -> some View {
        VStack(spacing: 0) {
            if let storageErr = model.storageErrorMessage, !storageErr.isEmpty {
                ActionErrorBanner(
                    message: storageErr,
                    flush: false,
                    onRetry: { Task { await model.loadWorkspaceState() } },
                    onDismiss: nil
                )
                .padding([.horizontal, .top])
            }
            if let rawConfig = model.workspace.activeRawConfig {
                RawConfigActiveBanner(
                    configName: rawConfig.displayName,
                    onExit: { Task { await model.exitRawConfigMode() } }
                )
                .padding([.horizontal, .top])
            }
            if tab != .overview && tab != .settings,
               let err = model.actionErrorMessage,
               !err.isEmpty,
               err != model.storageErrorMessage {
                ActionErrorBanner(
                    message: err,
                    flush: false,
                    onRetry: {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    },
                    onDismiss: { model.clearActionError() }
                )
                .padding([.horizontal, .top])
            }
            mobileTabContent(tab)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(theme.canvasBackground.ignoresSafeArea())
    }

    @ViewBuilder
    private func mobileTabContent(_ tab: AppSection) -> some View {
        switch tab {
        case .overview:
            let isCompact = sizeClass != .regular
            let sideBySideTopRow = !isCompact && !dynamicTypeSize.isAccessibilitySize
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    OverviewNoticesStack(
                        isRunning: model.isRunning,
                        restartRequired: model.effectiveRestartRequired,
                        restartReasons: model.effectiveRestartReasons,
                        components: model.runtimeComponents,
                        cacheActionMessage: model.cacheActionMessage,
                        actionErrorMessage: model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage,
                        onDismissError: { model.clearActionError() },
                        onRetryError: {
                            Task {
                                await model.refreshStatus()
                                await model.refreshGroupsAndMetrics()
                            }
                        }
                    )

                    if model.workspace.outbounds.isEmpty && model.effectiveGroups.isEmpty {
                        OverviewEmptyNodesStrip(
                            onImportClipboard: { uri in Task { await model.importShareLink(uri) } },
                            onOpenProxies: {
                                model.proxiesSubtab = .groups
                                model.selectedSection = .proxies
                            }
                        )
                    }

                    // Card 1: Full-Width Hero Control Card (Power + Focal Node + Embedded Mode Bar)
                    MobileOverviewHeroLeaf(model: model, compact: isCompact)

                    // Bottom Row: Dual-Series Throughput Chart + Session & TUN/Routing Card
                    if sideBySideTopRow {
                        Grid(alignment: .top, horizontalSpacing: 16, verticalSpacing: 16) {
                            GridRow {
                                MobileOverviewMetricsLeaf(model: model, compact: false)
                                    .gridCellColumns(3)
                                MobileOverviewSessionLeaf(model: model, compact: false)
                                    .gridCellColumns(2)
                            }
                        }
                    } else {
                        MobileOverviewMetricsLeaf(model: model, compact: isCompact)
                        MobileOverviewSessionLeaf(model: model, compact: isCompact)
                    }
                }
                .padding()
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                    Button {
                        Task { await model.reloadConfig() }
                    } label: {
                        Label("重载", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(!model.isRunning)
                }
            }
        case .proxies:
            ProxiesGroupsView(
                subtab: $model.proxiesSubtab,
                groups: model.groups,
                workspace: model.workspace,
                probingOutbounds: model.probingOutbounds,
                lastProbeBanner: model.lastProbeBanner,
                focusSearchTrigger: model.searchFocusTrigger,
                shouldAutoFocusSearch: model.pendingSearchFocusSection == .proxies,
                onConsumeSearchFocus: { model.consumeSearchFocus(for: .proxies) },
                onSelectMember: { g, m in Task { await model.selectMember(group: g, member: m) } },
                onProbeGroup: { g in Task { await model.probeGroup(group: g) } },
                onProbeOutbound: { tag in Task { await model.probeOutbound(tag: tag) } },
                onResetGroupAuto: { g in Task { await model.resetGroupAuto(group: g) } },
                onRefresh: { Task { await model.refreshGroupsAndMetrics() } },
                onCreateGroup: { grp in Task { await model.createGroup(grp) } },
                onImportShareLink: { uri in Task { await model.importShareLink(uri) } },
                onSaveOutbound: { ob in Task { await model.saveManualOutbound(ob) } },
                onImportOvpn: { raw, name in Task { await model.importOvpnConfig(raw, suggestedName: name) } },
                onDeleteOutbound: { id in Task { await model.deleteOutbound(id) } },
                onTogglePinOutbound: { id in Task { await model.togglePinOutbound(id) } },
                onSetOutboundDetour: { obId, targetId in Task { await model.setOutboundDetour(outboundId: obId, targetId: targetId) } },
                onAddSubscription: { name, url, kind in Task { await model.addSubscription(name: name, url: url, kind: kind) } },
                onRefreshSubscription: { id in Task { await model.refreshSubscription(id) } },
                onDeleteSubscription: { id in Task { await model.deleteSubscription(id) } }
            )
        case .routing:
            RulesDnsView(
                subtab: $model.routingSubtab,
                workspace: model.workspace,
                rules: model.rules,
                outboundMode: model.outboundMode,
                groups: model.effectiveGroups,
                dnsResponse: model.dnsResponse,
                dnsError: model.dnsError,
                isQueryingDns: model.isQueryingDns,
                cacheActionMessage: model.cacheActionMessage,
                focusSearchTrigger: model.searchFocusTrigger,
                shouldAutoFocusSearch: model.pendingSearchFocusSection == .routing,
                pendingRuleDraftDomain: model.pendingRuleDraftDomain,
                onConsumePendingRuleDraftDomain: { model.consumePendingRuleDraftDomain() },
                onConsumeSearchFocus: { model.consumeSearchFocus(for: .routing) },
                onSelectScheme: { id in Task { await model.selectRoutingScheme(id) } },
                onCreateScheme: { name in Task { await model.createRoutingScheme(name: name) } },
                onDuplicateScheme: { id in Task { await model.duplicateRoutingScheme(id) } },
                onDeleteScheme: { id in Task { await model.deleteRoutingScheme(id) } },
                onUpdateScheme: { scheme in Task { await model.updateRoutingScheme(scheme) } },
                onUpdateSimpleDns: { simple in Task { await model.updateSimpleDns(simple) } },
                onRefreshRules: { await model.refreshRules() },
                onQueryDns: { n, t, s in Task { await model.runDnsQuery(name: n, type: t, server: s) } },
                onFlushFakeIp: { Task { await model.flushFakeIpCache() } },
                onClearDnsCache: { Task { await model.clearCache(scope: "dns") } },
                onClearAllCache: { Task { await model.clearCache(scope: "all") } }
            )
        case .traffic:
            MobileTrafficLeaf(model: model)
        case .settings:
            SettingsView(model: model)
        }
    }
}

private struct MobileTrafficLeaf: View {
    @Bindable var model: NexusAppModel

    var body: some View {
        TrafficContainerView(
            subtab: $model.trafficSubtab,
            connections: model.connections,
            selectedDetail: model.selectedConnectionDetail,
            logs: model.logs,
            logLevel: $model.logLevel,
            logDomainFilter: $model.logDomainFilter,
            logSearch: $model.logSearch,
            isStreamingLogs: model.isLogStreaming,
            isLogsPaused: model.isLogPaused,
            focusSearchTrigger: model.searchFocusTrigger,
            shouldAutoFocusSearch: model.pendingSearchFocusSection == .traffic,
            onConsumeSearchFocus: { model.consumeSearchFocus(for: .traffic) },
            onRefreshConnections: { Task { await model.refreshGroupsAndMetrics() } },
            onInspectConnection: { id in Task { await model.inspectConnection(id: id) } },
            onDismissConnectionDetail: { model.dismissConnectionDetail() },
            onDiagnoseDomain: { host in model.openCommandPalette(initialQuery: host) },
            onCloseConnection: { id in Task { await model.closeConnection(id: id) } },
            onCloseAllConnections: { Task { await model.closeAllConnections() } },
            onApplyLogLevel: { lvl in Task { await model.applyLogLevel(lvl) } },
            onRefreshLogs: { await model.refreshLogs() },
            onClearLogs: { model.clearLogs() },
            onToggleLogPause: { model.toggleLogPause() }
        )
    }
}

private struct MobileOverviewHeroLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    var body: some View {
        let nonStorageError = model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage
        CurrentOutboundCard(
            activeProfileName: model.activeExitDisplayName,
            activeRttMs: model.activeGroupRttMs,
            isRunning: model.isRunning,
            uptimeSeconds: model.uptimeSeconds,
            outboundMode: model.outboundMode,
            restartRequired: model.effectiveRestartRequired,
            components: model.runtimeComponents,
            hasError: !model.isRunning && (nonStorageError?.isEmpty == false),
            compact: compact,
            onToggleRunning: { Task { await model.toggleRunning() } },
            onSelectMode: { mode in Task { await model.setOutboundMode(mode) } },
            onProbeActive: {
                if let g = model.effectiveGroups.first {
                    Task { await model.probeGroup(group: g.name) }
                }
            },
            onOpenProxies: {
                model.proxiesSubtab = .groups
                model.selectedSection = .proxies
            }
        )
    }
}

private struct MobileOverviewSessionLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    private var rulesTotal: Int {
        if !model.rules.isEmpty { return model.rules.count }
        return model.workspace.routingSchemes.first(where: { $0.id == model.workspace.activeRoutingSchemeId })?.rules.count
            ?? model.workspace.routingSchemes.first?.rules.count
            ?? 0
    }

    var body: some View {
        OverviewSessionCard(
            activeSessions: model.metrics.activeSessions,
            uploadTotalBytes: model.metrics.uploadBytes,
            downloadTotalBytes: model.metrics.downloadBytes,
            rulesCount: rulesTotal,
            tunEnabled: model.isRunning,
            tunSummary: model.isRunning ? "已接管" : "待机",
            showLocalInbounds: false,
            compact: compact,
            onOpenConnections: {
                model.trafficSubtab = .connections
                model.selectedSection = .traffic
            },
            onOpenRouting: {
                model.routingSubtab = .schemes
                model.selectedSection = .routing
            },
            onOpenTunSettings: {
                model.selectedSection = .settings
            }
        )
    }
}

private struct MobileOverviewMetricsLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    var body: some View {
        OverviewMetricsSection(
            metrics: model.metrics,
            isRunning: model.isRunning,
            rxHistory: model.rxHistory,
            txHistory: model.txHistory,
            rxRateBytesPerSec: model.rxRateBytesPerSec,
            txRateBytesPerSec: model.txRateBytesPerSec,
            compact: compact,
            onTapConnections: {
                model.trafficSubtab = .connections
                model.selectedSection = .traffic
            }
        )
    }
}
#endif
#else
@main
struct NexusPlaceholderMain {
    static func main() {}
}
#endif
