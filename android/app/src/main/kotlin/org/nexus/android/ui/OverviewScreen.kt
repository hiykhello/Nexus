package org.nexus.android.ui

import android.content.ClipboardManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.AndroidRunMode

@Composable
fun OverviewScreen(
    heroState: HeroConnectionState,
    powerSave: Boolean,
    uptimeMs: Long,
    activeTargetTitle: String,
    outboundMode: String,
    hasAnyOutbound: Boolean,
    activeExit: ActiveExitSummary,
    quickNodes: List<OutboundMemberSnapshot>,
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    isProbing: Boolean,
    metrics: MetricsSummary,
    downloadRateBps: Long,
    uploadRateBps: Long,
    downloadSamples: List<Long>,
    uploadSamples: List<Long>,
    excludedCount: Int,
    perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    diagnostic: String,
    errorDetail: String,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: (String) -> Unit,
    onSelectRoutingScheme: (String) -> Unit = {},
    onQuickPasteImport: (String) -> Unit,
    onSelectQuickNode: (OutboundMemberSnapshot) -> Unit,
    onSelectWorkspaceOutbound: (String) -> Unit = {},
    onProbeActiveGroup: () -> Unit,
    onClearCache: () -> Unit,
    onOpenProxies: () -> Unit,
    onOpenRouting: () -> Unit = onOpenProxies,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onOpenDiagnostics: (() -> Unit)? = null,
    runMode: AndroidRunMode = AndroidRunMode.VPN,
    bypassLan: Boolean = true,
    fakeIpEnabled: Boolean = false,
    onsetMarkers: List<SparklineOnset> = emptyList(),
    runtimeHealth: RuntimeHealthUi = RuntimeHealthUi(),
    onRestartCore: (() -> Unit)? = null,
    onUpdateHostSection: ((AndroidHostSection) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val listState = rememberLazyListState()
    val running = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isTwoColumn = windowSizeClass != NexusWindowSizeClass.COMPACT
    val activeScheme = workspaceState.activeRoutingScheme
    val primarySub = workspaceState.document.subscriptions.firstOrNull()

    val tunnelCard: @Composable (Modifier) -> Unit = { mod ->
        Column(modifier = mod) {
            FiveStateHeroCard(
                heroState = heroState,
                powerSave = powerSave,
                uptimeMs = uptimeMs,
                activeTargetTitle = activeTargetTitle,
                activeExit = activeExit,
                primarySub = primarySub,
                outboundCount = workspaceState.document.outbounds.size,
                routingSchemes = workspaceState.document.routingSchemes,
                activeRoutingSchemeId = activeScheme.id,
                errorDetail = errorDetail,
                outboundMode = outboundMode,
                runMode = runMode,
                onStartStop = onStartStop,
                onSwitchOutboundMode = onSwitchOutboundMode,
                onSelectRoutingScheme = onSelectRoutingScheme,
                onOpenProxies = onOpenProxies,
            )
        }
    }

    val trafficCard: @Composable (Modifier) -> Unit = { mod ->
        ThroughputSparklineCard(
            running = running,
            downloadRateBps = downloadRateBps,
            uploadRateBps = uploadRateBps,
            downloadSamples = downloadSamples,
            uploadSamples = uploadSamples,
            downloadTotalBytes = metrics.downloadBytes,
            uploadTotalBytes = metrics.uploadBytes,
            activeSessions = metrics.activeSessions,
            onsetMarkers = onsetMarkers,
            onClick = onOpenTraffic,
            modifier = mod,
        )
    }

    val serversCard: @Composable (Modifier) -> Unit = { mod ->
        QuickNodesCarouselCard(
            running = running,
            groupTag = activeExit.groupTag,
            groupDisplayName = activeExit.groupLabel,
            nodes = quickNodes,
            workspaceOutbounds = workspaceState.document.outbounds,
            subscriptions = workspaceState.document.subscriptions,
            activeSelectedTargetId = workspaceState.activeSelectedTargetId,
            isProbing = isProbing,
            onSelectNode = onSelectQuickNode,
            onSelectWorkspaceOutbound = onSelectWorkspaceOutbound,
            onQuickPasteImport = onQuickPasteImport,
            onProbeGroup = onProbeActiveGroup,
            onOpenProxies = onOpenProxies,
            maxVisibleNodes = if (windowSizeClass == NexusWindowSizeClass.MEDIUM) 4 else 6,
            nodeColumns = if (windowSizeClass == NexusWindowSizeClass.MEDIUM) 1 else 2,
            showP50Badge = windowSizeClass != NexusWindowSizeClass.MEDIUM,
            modifier = mod,
        )
    }

    val transitStrip: @Composable () -> Unit = {
        RouteTransitStrip(
            running = running,
            runMode = runMode,
            hostSection = workspaceState.host.android,
            perAppMode = perAppMode,
            excludedCount = excludedCount,
            bypassLan = bypassLan,
            outboundMode = outboundMode,
            ruleCount = activeScheme.rules.size,
            fakeIpEnabled = fakeIpEnabled,
            activeTargetTitle = activeTargetTitle,
            activeExit = activeExit,
            downloadRateBps = downloadRateBps,
            uploadRateBps = uploadRateBps,
            activeSessions = metrics.activeSessions,
            windowSizeClass = windowSizeClass,
            onOpenInbound = onOpenSplitTunnel,
            onOpenRouting = onOpenRouting,
            onOpenExit = onOpenProxies,
            onOpenTraffic = onOpenTraffic,
        )
    }

    val inboundCard: @Composable (Modifier) -> Unit = { mod ->
        TrafficSplitCard(
            running = running,
            excludedCount = excludedCount,
            perAppMode = perAppMode,
            localListen = workspaceState.host.android.localListen,
            tunMtu = workspaceState.host.android.tunMtu,
            diagnostic = diagnostic,
            onClearCache = onClearCache,
            onOpenSplitTunnel = onOpenSplitTunnel,
            onOpenConfig = onOpenSettings,
            onOpenDiagnostics = onOpenDiagnostics,
            hostSection = workspaceState.host.android,
            onUpdateHostSection = onUpdateHostSection,
            compactLayout = windowSizeClass == NexusWindowSizeClass.COMPACT,
            modifier = mod,
        )
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize().consumeWindowInsets(contentPadding),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!hasAnyOutbound) {
            item(key = "onboarding", contentType = "onboarding") {
                QuickOnboardingCard(onPasteClipboard = onQuickPasteImport)
            }
        }
        if (running && runtimeHealth.needsAttention) {
            item(key = "runtime_health", contentType = "runtime_health") {
                RuntimeHealthNoticeCard(health = runtimeHealth, onRestartCore = onRestartCore)
            }
        }

        if (isTwoColumn) {
            item(key = "grid_top_row", contentType = "grid_row") {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                    tunnelCard(Modifier.weight(1f))
                    trafficCard(Modifier.weight(1f))
                }
            }
            item(key = "route_transit", contentType = "route_transit") { transitStrip() }
            item(key = "grid_bottom_row", contentType = "grid_row") {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                    serversCard(Modifier.weight(1f))
                    inboundCard(Modifier.weight(1f))
                }
            }
        } else {
            item(key = "card_tunnel", contentType = "card_tunnel") { tunnelCard(Modifier.fillMaxWidth()) }
            item(key = "route_transit", contentType = "route_transit") { transitStrip() }
            item(key = "card_traffic", contentType = "card_traffic") { trafficCard(Modifier.fillMaxWidth()) }
            item(key = "card_servers", contentType = "card_servers") { serversCard(Modifier.fillMaxWidth()) }
            item(key = "card_inbound", contentType = "card_inbound") { inboundCard(Modifier.fillMaxWidth()) }
        }
    }
}

@Composable
internal fun QuickOnboardingCard(
    onPasteClipboard: (String) -> Unit,
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    OpticalCard(cornerRadius = 12.dp) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "暂无节点",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f),
            )
            FilledTonalButton(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    val clip = context.getSystemService(ClipboardManager::class.java)
                        ?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                    onPasteClipboard(clip)
                },
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Icon(painterResource(R.drawable.ic_paste), null, Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("导入", maxLines = 1)
            }
        }
    }
}
