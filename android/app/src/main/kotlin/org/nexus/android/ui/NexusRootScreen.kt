package org.nexus.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import org.nexus.android.apps.InstalledAppEntry
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.bridge.ipc.FakeIpFlushResult
import org.nexus.android.bridge.ipc.LiveRuleSnapshot
import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.LogRingEntry
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.ipc.WsEvent
import org.nexus.android.bridge.vpn.VpnTunnelState
import org.nexus.android.bridge.workspace.WorkspaceDefaults

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NexusRootScreen(
    running: Boolean,
    tunnelState: VpnTunnelState = if (running) VpnTunnelState.RUNNING else VpnTunnelState.STOPPED,
    startedAtMs: Long = 0L,
    lastError: String = "",
    powerSave: Boolean,
    localLogs: List<UiLogLine>,
    activeTargetTitle: String = "未选择",
    excludedPackages: Set<String>,
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    workspaceActions: WorkspaceUiActions = WorkspaceUiActions(),
    externalToast: String = "",
    onConsumeExternalToast: () -> Unit = {},
    onToggleExcluded: (String, Boolean) -> Unit,
    onBypassFromConnection: ((String) -> Unit)? = null,
    onAddExcludedBatch: ((Set<String>) -> Unit)? = null,
    onStartStop: (Boolean) -> Unit,
    onRestartVpn: () -> Unit = {},
    onSwitchOutboundMode: suspend (mode: String) -> String = { "" },
    onCreateRuleFromConnection: suspend (host: String, action: String, outbound: String) -> String = { _, _, _ -> "" },
    onImportRawConfig: suspend (String) -> String = { "" },
    onImportShareLink: suspend (String) -> String = { "" },
    onImportSubscription: suspend (String, String) -> String = { _, _ -> "" },
    onRefreshMetrics: suspend () -> MetricsSummary,
    onFetchStatus: (suspend () -> LiveStatusSnapshot?)? = null,
    onClearCache: suspend () -> Boolean,
    onClearCacheTarget: (suspend (String) -> Boolean)? = null,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseConnection: suspend (Long) -> Boolean,
    onCloseAllConnections: suspend () -> Boolean,
    onSelectMember: suspend (String, String) -> Boolean,
    onResetAuto: suspend (String) -> Boolean,
    onProbeGroup: suspend (String) -> Boolean,
    onProbeOutbound: (suspend (String) -> OutboundProbeResult)? = null,
    onFetchLiveRules: suspend () -> List<LiveRuleSnapshot> = { emptyList() },
    onQueryDns: suspend (String, String, String) -> DnsQueryResult = { _, _, _ -> DnsQueryResult(false, errorMessage = "未连接") },
    onFlushFakeIp: suspend () -> FakeIpFlushResult = { FakeIpFlushResult(false, message = "未连接") },
    onExplainRule: (suspend (target: String, routeMode: String) -> RuleExplainSummary?)? = null,
    onSetCoreLogLevel: (suspend (String) -> Boolean)? = null,
    commandShortcutNonce: Int = 0,
    wsStream: ((channels: List<String>, since: Long, intervalMs: Int) -> Flow<WsEvent>)? = null,
    statusStream: (() -> Flow<LiveStatusSnapshot>)? = null,
    connectionsStream: (() -> Flow<List<ActiveConnectionSnapshot>>)? = null,
    logsStream: ((since: Long, level: String, search: String) -> Flow<LogRingEntry>)? = null,
    onFetchLogs: suspend (String, String) -> List<UiLogLine>,
    onShareLogs: (String) -> Unit,
    previewMetrics: MetricsSummary? = null,
    previewApps: List<InstalledAppEntry>? = null,
    previewDownloadSamples: List<Long>? = null,
    previewUploadSamples: List<Long>? = null,
    previewActiveExit: ActiveExitSummary? = null,
    previewQuickNodes: List<OutboundMemberSnapshot>? = null,
    previewMemoryText: String? = null,
    previewOnsetMarkers: List<SparklineOnset>? = null,
    previewCachedGroups: List<OutboundGroupSnapshot>? = null,
) {
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current
    val layoutDirection = LocalLayoutDirection.current
    val windowSizeClass = rememberWindowSizeClass()
    val tabs = NexusTab.entries

    var logSearch by rememberSaveable { mutableStateOf("") }
    var logLevel by rememberSaveable { mutableStateOf("trace") }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var trafficSubTab by rememberSaveable { mutableIntStateOf(0) }
    var showSplitTunnel by rememberSaveable { mutableStateOf(false) }
    var showDiagnostics by rememberSaveable { mutableStateOf(false) }
    var showQuickCommand by rememberSaveable { mutableStateOf(false) }
    var quickCommandInitialQuery by rememberSaveable { mutableStateOf("") }
    var diagnostic by remember { mutableStateOf("") }
    var isProbingOverview by remember { mutableStateOf(false) }

    LaunchedEffect(externalToast) {
        if (externalToast.isNotBlank()) {
            diagnostic = externalToast
            onConsumeExternalToast()
        }
    }

    LaunchedEffect(commandShortcutNonce) {
        if (commandShortcutNonce > 0) {
            quickCommandInitialQuery = ""
            showQuickCommand = true
        }
    }

    val currentTab = tabs[selectedTab.coerceIn(0, tabs.lastIndex)]
    val outboundMode = workspaceState.outboundMode.ifBlank { "rule" }
    val perAppMode = workspaceState.host.android.perAppMode
    val activeRaw = workspaceState.document.activeRawConfig()

    val telemetry = rememberNexusTelemetryState(
        running = running,
        powerSave = powerSave,
        startedAtMs = startedAtMs,
        currentTab = currentTab,
        trafficSubTab = if (trafficSubTab == 0) "connections" else "logs",
        logLevel = logLevel,
        logSearch = logSearch,
        lifecycleOwner = lifecycleOwner,
        onRefreshMetrics = onRefreshMetrics,
        onFetchStatus = onFetchStatus,
        onFetchGroups = onFetchGroups,
        onFetchLogs = onFetchLogs,
        wsStream = wsStream,
        statusStream = statusStream,
        logsStream = logsStream,
        previewMetrics = previewMetrics,
        previewDownloadSamples = previewDownloadSamples,
        previewUploadSamples = previewUploadSamples,
        previewActiveExit = previewActiveExit,
        previewQuickNodes = previewQuickNodes,
        previewMemoryText = previewMemoryText,
        previewOnsetMarkers = previewOnsetMarkers,
        previewCachedGroups = previewCachedGroups,
    )

    BackHandler(enabled = showSplitTunnel) { showSplitTunnel = false }

    val liveRuntimeHealth = remember(running, telemetry.liveStatus, workspaceState.runtimeHealth) {
        resolveRuntimeHealthUi(running, telemetry.liveStatus, workspaceState.runtimeHealth)
    }
    val exitTimedOut = running &&
        telemetry.activeExit.memberName.isNotEmpty() &&
        (telemetry.activeExit.state.equals("timeout", ignoreCase = true) ||
            telemetry.activeExit.state.equals("unreachable", ignoreCase = true) ||
            telemetry.activeExit.latencyMs == 0L)
    val heroState = when {
        tunnelState == VpnTunnelState.STARTING -> HeroConnectionState.STARTING
        tunnelState == VpnTunnelState.ERROR -> HeroConnectionState.ERROR
        running && (exitTimedOut || liveRuntimeHealth.hasDegradedComponents) -> HeroConnectionState.DEGRADED
        running -> HeroConnectionState.CONNECTED
        else -> HeroConnectionState.STANDBY
    }

    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()
    LaunchedEffect(selectedTab, showSplitTunnel) { scrollBehavior.state.contentOffset = 0f }

    val scaffoldContent: @Composable () -> Unit = {
        Scaffold(
            modifier = Modifier.fillMaxSize().nestedScroll(scrollBehavior.nestedScrollConnection),
            containerColor = MaterialTheme.colorScheme.surface,
            topBar = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    NexusTopAppBar(
                        showSplitTunnel = showSplitTunnel,
                        perAppMode = perAppMode,
                        currentTab = currentTab,
                        windowSizeClass = windowSizeClass,
                        heroState = heroState,
                        activeProfileName = activeTargetTitle,
                        scrollBehavior = scrollBehavior,
                        onOpenConfig = { selectedTab = NexusTab.PROXIES.ordinal },
                        onCloseSplitTunnel = { showSplitTunnel = false },
                        onOpenQuickCommand = {
                            quickCommandInitialQuery = ""
                            showQuickCommand = true
                        },
                    )
                    if (workspaceState.isStorageBlocked && !showSplitTunnel) {
                        StorageErrorTopBar(message = workspaceState.storageError)
                    }
                    if (activeRaw != null && !showSplitTunnel) {
                        ActiveRawConfigTopBar(
                            name = activeRaw.displayName,
                            onExit = { scope.launch { diagnostic = workspaceActions.onExitRawConfig() } },
                        )
                    }
                }
            },
            bottomBar = {
                if (windowSizeClass == NexusWindowSizeClass.COMPACT && !showSplitTunnel) {
                    CompactBottomChrome(
                        tabs = tabs,
                        selectedTab = selectedTab,
                        onSelectTab = { selectedTab = it },
                    )
                }
            },
        ) { innerPadding ->
            val screenPadding = PaddingValues(
                start = innerPadding.calculateStartPadding(layoutDirection) + 16.dp,
                end = innerPadding.calculateEndPadding(layoutDirection) + 16.dp,
                top = innerPadding.calculateTopPadding() + 8.dp,
                bottom = innerPadding.calculateBottomPadding() + 16.dp,
            )

            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                Box(modifier = Modifier.widthIn(max = 1120.dp).fillMaxSize()) {
                    if (showSplitTunnel) {
                        val h = workspaceState.host
                        SplitTunnelScreen(
                            running = running,
                            excludedPackages = excludedPackages,
                            onToggleExcluded = onToggleExcluded,
                            onRestartVpn = onRestartVpn,
                            windowSizeClass = windowSizeClass,
                            contentPadding = innerPadding,
                            previewApps = previewApps,
                            perAppMode = h.android.perAppMode,
                            onPerAppModeChange = { m -> scope.launch { workspaceActions.onUpdateHost(h.copy(android = h.android.copy(perAppMode = m))) } },
                            excludeSelfFromVpn = h.android.excludeSelfFromVpn,
                            onToggleExcludeSelf = { v -> scope.launch { workspaceActions.onUpdateHost(h.copy(android = h.android.copy(excludeSelfFromVpn = v))) } },
                            allowBypass = h.android.allowBypass,
                            onToggleAllowBypass = { v -> scope.launch { workspaceActions.onUpdateHost(h.copy(android = h.android.copy(allowBypass = v))) } },
                            onAddExcludedBatch = onAddExcludedBatch,
                        )
                    } else {
                        val reducedMotion = isReducedMotionEnabled()
                        AnimatedContent(
                            targetState = currentTab,
                            transitionSpec = { nexusPageTransition(reducedMotion) },
                            label = "nexusTabTransition",
                        ) { tab ->
                            when (tab) {
                                NexusTab.OVERVIEW -> {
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
                                        memoryText = telemetry.memoryText,
                                        isProbing = isProbingOverview,
                                        metrics = telemetry.metrics,
                                        downloadRateBps = telemetry.downloadRateBps,
                                        uploadRateBps = telemetry.uploadRateBps,
                                        downloadSamples = telemetry.downloadSamples,
                                        uploadSamples = telemetry.uploadSamples,
                                        excludedCount = excludedPackages.size,
                                        perAppMode = perAppMode,
                                        diagnostic = diagnostic,
                                        errorDetail = lastError,
                                        windowSizeClass = windowSizeClass,
                                        contentPadding = screenPadding,
                                        onStartStop = { onStartStop(running) },
                                        onSwitchOutboundMode = { m ->
                                            scope.launch {
                                                diagnostic = onSwitchOutboundMode(m)
                                                if (running) telemetry.recordOnset(if (m == "global") "全局" else if (m == "direct") "直连" else "规则")
                                            }
                                        },
                                        onSelectRoutingScheme = { schemeId ->
                                            scope.launch {
                                                diagnostic = workspaceActions.onSelectRoutingScheme(schemeId)
                                                if (running) telemetry.recordOnset("规则")
                                            }
                                        },
                                        onQuickPasteImport = { raw ->
                                            scope.launch {
                                                diagnostic = importClipboardPayload(
                                                    raw = raw,
                                                    onImportWorkspaceShare = workspaceActions.onImportShareUri,
                                                    onImportWorkspaceBackup = workspaceActions.onImportWorkspaceJson,
                                                    onImportRawConfig = onImportRawConfig,
                                                    onImportSubscription = onImportSubscription,
                                                    onImportShareLink = onImportShareLink,
                                                )
                                                selectedTab = NexusTab.PROXIES.ordinal
                                            }
                                        },
                                        onSelectQuickNode = { node ->
                                            val tag = telemetry.activeExit.groupTag.ifEmpty { return@OverviewScreen }
                                            scope.launch {
                                                val ok = onSelectMember(tag, node.name)
                                                diagnostic = if (ok) "已切换 ${node.label}" else "切换失败"
                                                if (ok) {
                                                    telemetry.recordOnset(node.label)
                                                    telemetry.applyPrimaryGroups(onFetchGroups(), tag)
                                                }
                                            }
                                        },
                                        onSelectWorkspaceOutbound = { outboundId ->
                                            scope.launch {
                                                diagnostic = workspaceActions.onSelectGroupTarget(
                                                    WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
                                                    outboundId,
                                                )
                                            }
                                        },
                                        onProbeActiveGroup = {
                                            val tag = telemetry.activeExit.groupTag.ifEmpty { return@OverviewScreen }
                                            scope.launch {
                                                isProbingOverview = true
                                                val ok = onProbeGroup(tag)
                                                if (ok) {
                                                    delay(650L)
                                                    telemetry.applyPrimaryGroups(onFetchGroups(), tag)
                                                    diagnostic = "测速完成"
                                                } else {
                                                    diagnostic = "测速失败"
                                                }
                                                isProbingOverview = false
                                            }
                                        },
                                        onClearCache = { scope.launch { diagnostic = if (onClearCache()) "缓存已清理" else "清理失败" } },
                                        onOpenProxies = { selectedTab = NexusTab.PROXIES.ordinal },
                                        onOpenRouting = { selectedTab = NexusTab.ROUTING.ordinal },
                                        onOpenTraffic = { selectedTab = NexusTab.TRAFFIC.ordinal },
                                        onOpenSettings = { selectedTab = NexusTab.SETTINGS.ordinal },
                                        onOpenSplitTunnel = { showSplitTunnel = true },
                                        onOpenDiagnostics = { showDiagnostics = true },
                                        runMode = workspaceState.host.android.runMode,
                                        bypassLan = workspaceState.host.android.bypassLan,
                                        fakeIpEnabled = dnsCfg.mode == "simple" && dnsCfg.simple.fakeIpEnabled,
                                        onsetMarkers = telemetry.onsetMarkers,
                                        runtimeHealth = liveRuntimeHealth,
                                        onRestartCore = onRestartVpn,
                                        onUpdateHostSection = { next ->
                                            scope.launch { diagnostic = workspaceActions.onUpdateHost(workspaceState.host.copy(android = next, inbounds = emptyList())) }
                                        },
                                    )
                                }

                                NexusTab.PROXIES -> ProxiesScreen(
                                    running = running,
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    onFetchGroups = onFetchGroups,
                                    onSelectMember = { g, m ->
                                        val label = telemetry.cachedGroups
                                            .firstOrNull { it.tag == g }
                                            ?.members?.firstOrNull { it.name == m }?.label ?: m
                                        onSelectMember(g, m).also { ok -> if (ok && running) telemetry.recordOnset(label) }
                                    },
                                    onResetAuto = { g -> onResetAuto(g).also { ok -> if (ok && running) telemetry.recordOnset("自动") } },
                                    onProbeGroup = onProbeGroup,
                                    onProbeOutbound = onProbeOutbound,
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                    onOpenOverview = { selectedTab = NexusTab.OVERVIEW.ordinal },
                                )

                                NexusTab.ROUTING -> RoutingScreen(
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    contentPadding = innerPadding,
                                    onOpenDiagnostics = { showDiagnostics = true },
                                )

                                NexusTab.TRAFFIC -> TrafficScreen(
                                    subTab = trafficSubTab,
                                    onSelectSubTab = { trafficSubTab = it },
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
                                    onBypassPackage = { pkg -> onBypassFromConnection?.invoke(pkg) ?: onToggleExcluded(pkg, true) },
                                    onDiagnoseHost = { host -> quickCommandInitialQuery = host; showQuickCommand = true },
                                    downloadRateBps = telemetry.downloadRateBps,
                                    uploadRateBps = telemetry.uploadRateBps,
                                    logs = if (telemetry.ringLogs.isNotEmpty()) telemetry.ringLogs else localLogs,
                                    logSearch = logSearch,
                                    onLogSearchChange = { logSearch = it },
                                    logLevel = logLevel,
                                    onLogLevelChange = { logLevel = it },
                                    onRefreshLogs = { scope.launch { telemetry.ringLogs = onFetchLogs(logLevel, logSearch) } },
                                    onShareLogs = onShareLogs,
                                    sseStreaming = telemetry.logsSseActive,
                                    coreLogLevel = workspaceState.host.common.logLevel,
                                    onSetCoreLogLevel = onSetCoreLogLevel,
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                )

                                NexusTab.SETTINGS -> ConfigScreen(
                                    diagnostic = diagnostic,
                                    onDiagnosticChange = { diagnostic = it },
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                    onOpenSplitTunnel = { showSplitTunnel = true },
                                    onOpenDiagnostics = { showDiagnostics = true },
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    NexusAdaptiveShell(
        windowSizeClass = windowSizeClass,
        tabs = tabs,
        selectedTab = selectedTab,
        currentTab = currentTab,
        showSplitTunnel = showSplitTunnel,
        running = running,
        heroState = heroState,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        onSelectTab = { idx -> showSplitTunnel = false; selectedTab = idx },
        onStartStop = { onStartStop(running) },
        onOpenQuickCommand = { quickCommandInitialQuery = ""; showQuickCommand = true },
        scaffoldContent = scaffoldContent,
    )

    NexusRootModals(
        showDiagnostics = showDiagnostics,
        onDismissDiagnostics = { showDiagnostics = false },
        showQuickCommand = showQuickCommand,
        quickCommandInitialQuery = quickCommandInitialQuery,
        onDismissQuickCommand = { showQuickCommand = false },
        running = running,
        outboundMode = outboundMode,
        workspaceState = workspaceState,
        workspaceActions = workspaceActions,
        telemetry = telemetry,
        windowSizeClass = windowSizeClass,
        scope = scope,
        onDiagnostic = { diagnostic = it },
        onFetchLiveRules = onFetchLiveRules,
        onQueryDns = onQueryDns,
        onFlushFakeIp = onFlushFakeIp,
        onClearCache = onClearCache,
        onClearCacheTarget = onClearCacheTarget,
        onSwitchOutboundMode = onSwitchOutboundMode,
        onSelectMember = onSelectMember,
        onFetchGroups = onFetchGroups,
        onProbeGroup = onProbeGroup,
        onOpenSplitTunnel = { showSplitTunnel = true },
        onCreateRuleFromConnection = onCreateRuleFromConnection,
        onExplainRule = onExplainRule,
    )
}
