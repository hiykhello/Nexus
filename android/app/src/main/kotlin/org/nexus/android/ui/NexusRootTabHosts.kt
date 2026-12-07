package org.nexus.android.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.WorkspaceDefaults

/**
 * Leaf host scoping 1Hz Overview telemetry reads (`uptimeMs`, `metrics`, `downloadRateBps`,
 * `uploadRateBps`, `downloadSamples`, `uploadSamples`, `onsetMarkers`) strictly to Overview
 * so switching to Proxies / Routing / Settings / SplitTunnel incurs zero 1Hz recompositions.
 */
@Composable
internal fun OverviewTabHost(
    heroState: HeroConnectionState,
    running: Boolean,
    powerSave: Boolean,
    activeTargetTitle: String,
    outboundMode: String,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    telemetry: NexusTelemetryState,
    liveRuntimeHealth: RuntimeHealthUi,
    excludedCount: Int,
    perAppMode: AndroidPerAppMode,
    diagnostic: String,
    errorDetail: String,
    isProbingOverview: Boolean,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    scope: CoroutineScope,
    onSetDiagnostic: (String) -> Unit,
    onSetProbingOverview: (Boolean) -> Unit,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: suspend (String) -> String,
    onImportRawConfig: suspend (String) -> String,
    onImportSubscription: suspend (String, String) -> String,
    onImportShareLink: suspend (String) -> String,
    onSelectMember: suspend (String, String) -> Boolean,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>,
    onProbeGroup: suspend (String) -> Boolean,
    onClearCache: suspend () -> Boolean,
    onRestartCore: () -> Unit,
    onOpenProxies: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onOpenDiagnostics: () -> Unit,
) {
    val dnsCfg = workspaceState.document.dns
    OverviewScreen(
        heroState = heroState,
        powerSave = powerSave,
        uptimeMs = telemetry.uptimeMs,
        activeTargetTitle = activeTargetTitle,
        outboundMode = outboundMode,
        hasAnyOutbound = workspaceState.hasAnyOutbound,
        activeExit = telemetry.activeExit,
        quickNodes = telemetry.quickNodes,
        workspaceState = workspaceState,
        isProbing = isProbingOverview,
        metrics = telemetry.metrics,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        downloadSamples = telemetry.downloadSamples,
        uploadSamples = telemetry.uploadSamples,
        excludedCount = excludedCount,
        perAppMode = perAppMode,
        diagnostic = diagnostic,
        errorDetail = errorDetail,
        windowSizeClass = windowSizeClass,
        contentPadding = contentPadding,
        onStartStop = onStartStop,
        onSwitchOutboundMode = { m ->
            scope.launch {
                onSetDiagnostic(onSwitchOutboundMode(m))
                if (running) telemetry.recordOnset(if (m == "global") "全局" else if (m == "direct") "直连" else "规则")
            }
        },
        onSelectRoutingScheme = { schemeId ->
            scope.launch {
                onSetDiagnostic(workspaceActions.onSelectRoutingScheme(schemeId))
                if (running) telemetry.recordOnset("规则")
            }
        },
        onQuickPasteImport = { raw ->
            scope.launch {
                onSetDiagnostic(
                    importClipboardPayload(
                        raw = raw,
                        onImportWorkspaceShare = workspaceActions.onImportShareUri,
                        onImportWorkspaceBackup = workspaceActions.onImportWorkspaceJson,
                        onImportRawConfig = onImportRawConfig,
                        onImportSubscription = onImportSubscription,
                        onImportShareLink = onImportShareLink,
                    ),
                )
                onOpenProxies()
            }
        },
        onSelectQuickNode = { node ->
            val tag = telemetry.activeExit.groupTag.ifEmpty { return@OverviewScreen }
            scope.launch {
                val ok = onSelectMember(tag, node.name)
                onSetDiagnostic(if (ok) "已切换 ${node.label}" else "切换失败")
                if (ok) {
                    telemetry.recordOnset(node.label)
                    telemetry.applyPrimaryGroups(onFetchGroups(), tag)
                }
            }
        },
        onSelectWorkspaceOutbound = { outboundId ->
            scope.launch {
                onSetDiagnostic(
                    workspaceActions.onSelectGroupTarget(
                        WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
                        outboundId,
                    ),
                )
            }
        },
        onProbeActiveGroup = {
            val tag = telemetry.activeExit.groupTag.ifEmpty { return@OverviewScreen }
            scope.launch {
                onSetProbingOverview(true)
                val ok = onProbeGroup(tag)
                if (ok) {
                    delay(650L)
                    telemetry.applyPrimaryGroups(onFetchGroups(), tag)
                    onSetDiagnostic("测速完成")
                } else {
                    onSetDiagnostic("测速失败")
                }
                onSetProbingOverview(false)
            }
        },
        onClearCache = { scope.launch { onSetDiagnostic(if (onClearCache()) "缓存已清理" else "清理失败") } },
        onOpenProxies = onOpenProxies,
        onOpenRouting = onOpenRouting,
        onOpenTraffic = onOpenTraffic,
        onOpenSettings = onOpenSettings,
        onOpenSplitTunnel = onOpenSplitTunnel,
        onOpenDiagnostics = onOpenDiagnostics,
        runMode = workspaceState.host.android.runMode,
        bypassLan = workspaceState.host.android.bypassLan,
        fakeIpEnabled = dnsCfg.mode == "simple" && dnsCfg.simple.fakeIpEnabled,
        onsetMarkers = telemetry.onsetMarkers,
        runtimeHealth = liveRuntimeHealth,
        onRestartCore = onRestartCore,
        onUpdateHostSection = { next ->
            scope.launch { onSetDiagnostic(workspaceActions.onUpdateHost(workspaceState.host.copy(android = next))) }
        },
    )
}

/**
 * Leaf host scoping Traffic telemetry reads (`wsLiveConnections`, `downloadRateBps`,
 * `uploadRateBps`, `ringLogs`, `logsSseActive`) strictly to the Traffic tab.
 */
@Composable
internal fun TrafficTabHost(
    subTab: Int,
    onSelectSubTab: (Int) -> Unit,
    running: Boolean,
    powerSave: Boolean,
    excludedPackages: Set<String>,
    perAppMode: AndroidPerAppMode,
    telemetry: NexusTelemetryState,
    localLogs: List<UiLogLine>,
    logSearch: String,
    onLogSearchChange: (String) -> Unit,
    logLevel: String,
    onLogLevelChange: (String) -> Unit,
    coreLogLevel: String,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    scope: CoroutineScope,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>,
    connectionsStream: (() -> Flow<List<ActiveConnectionSnapshot>>)?,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseConnection: suspend (Long) -> Boolean,
    onCloseAllConnections: suspend () -> Boolean,
    onCreateRuleFromConnection: suspend (String, String, String) -> String,
    onBypassPackage: (String) -> Unit,
    onDiagnoseHost: (String) -> Unit,
    onFetchLogs: suspend (String, String) -> List<UiLogLine>,
    onShareLogs: (String) -> Unit,
    onSetCoreLogLevel: (suspend (String) -> Boolean)?,
) {
    TrafficScreen(
        subTab = subTab,
        onSelectSubTab = onSelectSubTab,
        running = running,
        powerSave = powerSave,
        excludedPackages = excludedPackages,
        perAppMode = perAppMode,
        onFetchConnections = onFetchConnections,
        wsActive = telemetry.wsActive && !powerSave,
        wsConnections = telemetry.wsLiveConnections,
        connectionsStream = connectionsStream,
        onInspectConnection = onInspectConnection,
        onResolveOwnerPackage = onResolveOwnerPackage,
        onCloseConnection = onCloseConnection,
        onCloseAllConnections = onCloseAllConnections,
        onCreateRuleFromConnection = onCreateRuleFromConnection,
        onBypassPackage = onBypassPackage,
        onDiagnoseHost = onDiagnoseHost,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        logs = if (telemetry.ringLogs.isNotEmpty()) telemetry.ringLogs else localLogs,
        logSearch = logSearch,
        onLogSearchChange = onLogSearchChange,
        logLevel = logLevel,
        onLogLevelChange = onLogLevelChange,
        onRefreshLogs = { scope.launch { telemetry.ringLogs = onFetchLogs(logLevel, logSearch) } },
        onShareLogs = onShareLogs,
        sseStreaming = telemetry.logsSseActive,
        coreLogLevel = coreLogLevel,
        onSetCoreLogLevel = onSetCoreLogLevel,
        windowSizeClass = windowSizeClass,
        contentPadding = contentPadding,
    )
}
