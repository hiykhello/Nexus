#if os(macOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Primary macOS Dashboard built with `NavigationSplitView` sidebar (canonical 5 tabs),
/// conditional top-level `RawConfigActiveBanner`, calm single-focal Overview, and global `⌘K` Palette.
struct DashboardView: View {
    @Bindable var model: NexusAppModel
    @Environment(\.nexusTheme) private var theme

    private var sidebarSelection: Binding<AppSection?> {
        Binding(
            get: { model.selectedSection },
            set: { if let section = $0 { model.selectedSection = section } }
        )
    }

    var body: some View {
        NavigationSplitView {
            List(AppSection.allCases, selection: sidebarSelection) { section in
                Label(section.rawValue, systemImage: section.systemImage)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 220)
            .safeAreaInset(edge: .top) {
                HStack(spacing: 8) {
                    NexusBrandMark(size: 24)
                    Text("Nexus")
                        .font(.headline.weight(.bold))
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 14)
                .padding(.top, 10)
                .padding(.bottom, 6)
            }
            .safeAreaInset(edge: .bottom) {
                SidebarStatusFooter(model: model)
            }
        } detail: {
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
                if model.selectedSection != .overview,
                   model.selectedSection != .settings,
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
                detailContent(for: model.selectedSection)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(theme.canvasBackground)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    model.openCommandPalette()
                } label: {
                    Label("命令", systemImage: "magnifyingglass")
                }
                .help("命令 (⌘K)")

                Button {
                    Task {
                        await model.refreshStatus()
                        await model.refreshGroupsAndMetrics()
                    }
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .help("刷新")

                Button {
                    Task { await model.reloadConfig() }
                } label: {
                    Label("重载", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(!model.isRunning)
                .help("重载 (⌘R)")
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

    @ViewBuilder
    private func detailContent(for section: AppSection) -> some View {
        switch section {
        case .overview:
            OverviewPane(model: model)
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
                onQueryDns: { name, type, srv in Task { await model.runDnsQuery(name: name, type: type, server: srv) } },
                onFlushFakeIp: { Task { await model.flushFakeIpCache() } },
                onClearDnsCache: { Task { await model.clearCache(scope: "dns") } },
                onClearAllCache: { Task { await model.clearCache(scope: "all") } }
            )
        case .traffic:
            DashboardTrafficLeaf(model: model)
        case .settings:
            SettingsView(model: model)
        }
    }
}

private struct SidebarStatusFooter: View {
    var model: NexusAppModel
    @Environment(\.nexusTheme) private var theme

    private var statusDotColor: Color {
        if !model.isRunning { return theme.secondaryInk }
        return model.runtimeComponents.allHealthy ? theme.signalEmerald : theme.danger
    }

    private var statusLabel: String {
        if !model.isRunning { return "已停止" }
        return model.runtimeComponents.allHealthy ? "运行中" : "异常"
    }

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(statusDotColor)
                .frame(width: 7, height: 7)
                .accessibilityHidden(true)
            Text(statusLabel)
                .font(.caption.weight(.medium))
                .foregroundStyle(theme.secondaryInk)
            Spacer(minLength: 4)
            Text(NexusDisplayCopy.outboundModeTitle(model.outboundMode))
                .font(.caption2.weight(.medium))
                .foregroundStyle(theme.secondaryInk)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(theme.chassisBackground)
        .overlay(alignment: .top) { Divider() }
        .accessibilityElement(children: .combine)
    }
}

struct OverviewPane: View {
    var model: NexusAppModel
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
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

                // Card 1: Full-Width Hero Control Card (Power + Focal Node + 3 Telemetry Rows + Embedded Mode Bar)
                OverviewHeroLeaf(model: model)

                // Bottom Golden ~62:38 Row: Unified Dual-Series Throughput Chart + Session & TUN/Inbound Card
                if dynamicTypeSize.isAccessibilitySize {
                    VStack(spacing: 14) {
                        OverviewLiveMetricsLeaf(model: model)
                        OverviewSessionLeaf(model: model)
                    }
                } else {
                    Grid(alignment: .top, horizontalSpacing: 16, verticalSpacing: 16) {
                        GridRow {
                            OverviewLiveMetricsLeaf(model: model)
                                .gridCellColumns(3)
                            OverviewSessionLeaf(model: model)
                                .gridCellColumns(2)
                        }
                    }
                }
            }
            .frame(maxWidth: 1080)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 24)
            .padding(.vertical, 20)
        }
    }
}

private struct OverviewHeroLeaf: View {
    var model: NexusAppModel

    private var primaryListen: String? {
        let d = model.hostConfig.desktop
        if d.enableMixed && !d.mixedListen.isEmpty { return d.mixedListen }
        if d.enableSocks && !d.socksListen.isEmpty { return d.socksListen }
        if d.enableHttp && !d.httpListen.isEmpty { return d.httpListen }
        return nil
    }

    var body: some View {
        let nonStorageError = model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage
        CurrentOutboundCard(
            activeProfileName: model.activeExitDisplayName,
            activeRttMs: model.activeGroupRttMs,
            isRunning: model.isRunning,
            uptimeSeconds: model.uptimeSeconds,
            outboundMode: model.outboundMode,
            listenSummary: primaryListen,
            restartRequired: model.effectiveRestartRequired,
            components: model.runtimeComponents,
            hasError: !model.isRunning && (nonStorageError?.isEmpty == false),
            compact: false,
            onToggleRunning: { Task { await model.toggleRunning() } },
            onSelectMode: { mode in Task { await model.setOutboundMode(mode) } },
            onProbeActive: {
                if let g = model.effectiveGroups.first {
                    Task { await model.probeGroup(group: g.tag) }
                }
            },
            onOpenProxies: {
                model.proxiesSubtab = .groups
                model.selectedSection = .proxies
            }
        )
    }
}

private struct OverviewSessionLeaf: View {
    var model: NexusAppModel

    private var rulesTotal: Int {
        if !model.rules.isEmpty { return model.rules.count }
        return model.workspace.routingSchemes.first(where: { $0.id == model.workspace.activeRoutingSchemeId })?.rules.count
            ?? model.workspace.routingSchemes.first?.rules.count
            ?? 0
    }

    private var inboundsInfo: (active: Bool, summary: String) {
        let d = model.hostConfig.desktop
        let count = (d.enableMixed ? 1 : 0) + (d.enableHttp ? 1 : 0) + (d.enableSocks ? 1 : 0)
        if count == 0 { return (false, "未开启") }
        if count > 1 { return (true, "\(count) 协议") }
        let raw = d.enableMixed ? d.mixedListen : (d.enableSocks ? d.socksListen : d.httpListen)
        if let port = raw.split(separator: ":").last {
            return (true, ":\(port)")
        }
        return (true, "已开启")
    }

    var body: some View {
        let d = model.hostConfig.desktop
        let inb = inboundsInfo
        OverviewSessionCard(
            activeSessions: model.metrics.activeSessions,
            uploadTotalBytes: model.metrics.uploadBytes,
            downloadTotalBytes: model.metrics.downloadBytes,
            rulesCount: rulesTotal,
            tunEnabled: d.enableTun,
            tunSummary: d.enableTun ? "MTU \(d.tunMtu)" : "未开启",
            inboundsActive: inb.active,
            inboundsSummary: inb.summary,
            showLocalInbounds: true,
            compact: false,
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
            },
            onOpenInboundsSettings: {
                model.selectedSection = .settings
            }
        )
    }
}

private struct DashboardTrafficLeaf: View {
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

private struct OverviewLiveMetricsLeaf: View {
    var model: NexusAppModel

    var body: some View {
        OverviewMetricsSection(
            isRunning: model.isRunning,
            rxHistory: model.rxHistory,
            txHistory: model.txHistory,
            rxRateBytesPerSec: model.rxRateBytesPerSec,
            txRateBytesPerSec: model.txRateBytesPerSec,
            compact: false
        )
    }
}
#endif
