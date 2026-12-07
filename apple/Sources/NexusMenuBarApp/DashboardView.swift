#if os(macOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Primary macOS Dashboard built with `NavigationSplitView` sidebar (canonical 5 tabs),
/// conditional top-level `RawConfigActiveBanner`, Live Route Transit Strip, and global `⌘K` Palette.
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
                    Label("快捷命令", systemImage: "magnifyingglass")
                }
                .help("快捷命令 (⌘K)")

                Button {
                    Task {
                        await model.refreshStatus()
                        await model.refreshGroupsAndMetrics()
                    }
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .help("刷新状态")

                Button {
                    Task { await model.reloadConfig() }
                } label: {
                    Label("重载配置", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(!model.isRunning)
                .help("重载配置 (⌘R)")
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

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                StatusBadgeView(
                    isOnline: model.isRunning && model.runtimeComponents.allHealthy,
                    label: !model.isRunning ? "离线" : (model.runtimeComponents.allHealthy ? "在线" : "异常")
                )
                Spacer()
                Text(NexusDisplayCopy.outboundModeTitle(model.outboundMode))
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            Text(String(format: "应用内存 %.1f MiB", model.residentMemoryMiB))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(10)
        .background(theme.chassisBackground)
        .overlay(alignment: .top) { Divider() }
    }
}

struct OverviewPane: View {
    var model: NexusAppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                OverviewHeaderControls(
                    activeProfileName: model.activeExitDisplayName,
                    isRunning: model.isRunning,
                    statusSummary: model.statusSummary,
                    workspaceSummary: model.workspaceSummaryText,
                    outboundMode: model.outboundMode,
                    routingSchemes: model.workspace.routingSchemes,
                    activeRoutingSchemeId: model.workspace.activeRoutingSchemeId,
                    restartRequired: model.effectiveRestartRequired,
                    restartReasons: model.effectiveRestartReasons,
                    components: model.runtimeComponents,
                    cacheActionMessage: model.cacheActionMessage,
                    actionErrorMessage: model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage,
                    showPrimaryRefreshActions: false,
                    onSelectMode: { mode in Task { await model.setOutboundMode(mode) } },
                    onSelectRoutingScheme: { id in Task { await model.selectRoutingScheme(id) } },
                    onDismissError: { model.clearActionError() },
                    onRetryError: {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    }
                )
                OverviewTransitLeaf(model: model)
                OverviewLiveMetricsLeaf(model: model)
            }
            .padding()
        }
    }
}

private struct OverviewTransitLeaf: View {
    var model: NexusAppModel

    var body: some View {
        RouteTransitStripView(
            isRunning: model.isRunning,
            inboundLabel: model.transitInboundLabel,
            inboundDetail: model.transitInboundDetail,
            outboundMode: model.outboundMode,
            activeSchemeName: model.activeRoutingSchemeName,
            rulesCount: model.rules.count,
            fakeIpEnabled: model.workspace.dns.simple.fakeIpEnabled,
            primaryGroup: model.primaryGroup,
            activeRttMs: model.activeGroupRttMs,
            rxRateBytesPerSec: model.rxRateBytesPerSec,
            txRateBytesPerSec: model.txRateBytesPerSec,
            activeSessions: model.metrics.activeSessions,
            onTapInbound: { model.selectedSection = .settings },
            onTapRouting: { model.selectedSection = .routing },
            onTapProxies: { model.selectedSection = .proxies },
            onSelectMember: { g, m in Task { await model.selectMember(group: g, member: m) } },
            onProbeGroup: { g in Task { await model.probeGroup(group: g) } },
            onTapTraffic: { model.selectedSection = .traffic }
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
            metrics: model.metrics,
            diagnostics: model.diagnostics,
            network: model.network,
            isRunning: model.isRunning,
            residentMemoryMiB: model.residentMemoryMiB,
            coreMemoryMiB: model.coreMemoryMiB,
            workers: max(model.statusWorkers, model.hostConfig.workers),
            rxHistory: model.rxHistory,
            txHistory: model.txHistory,
            onsetMarkers: model.sparklineOnsets,
            rxRateBytesPerSec: model.rxRateBytesPerSec,
            txRateBytesPerSec: model.txRateBytesPerSec
        )
    }
}
#endif
