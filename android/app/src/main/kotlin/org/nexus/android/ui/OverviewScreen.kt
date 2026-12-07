package org.nexus.android.ui

import android.content.ClipboardManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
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
import org.nexus.android.ui.theme.NexusTheme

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
    val ext = NexusTheme.colors
    val listState = rememberLazyListState()
    val reducedMotion = isReducedMotionEnabled()
    val running = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isExpanded = windowSizeClass == NexusWindowSizeClass.EXPANDED
    val activeScheme = workspaceState.activeRoutingScheme

    val heroSection: @Composable (Modifier) -> Unit = { mod ->
        FiveStateHeroCard(
            heroState = heroState,
            powerSave = powerSave,
            uptimeMs = uptimeMs,
            activeTargetTitle = activeTargetTitle,
            activeExit = activeExit,
            routingSchemes = workspaceState.document.routingSchemes,
            activeRoutingSchemeId = activeScheme.id,
            errorDetail = errorDetail,
            outboundMode = outboundMode,
            onStartStop = onStartStop,
            onSwitchOutboundMode = onSwitchOutboundMode,
            onSelectRoutingScheme = onSelectRoutingScheme,
            onOpenProxies = onOpenProxies,
            modifier = mod,
        )
    }

    val trafficSection: @Composable (Modifier) -> Unit = { mod ->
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

    val nodesSection: @Composable (Modifier) -> Unit = { mod ->
        QuickNodesCarouselCard(
            running = running,
            groupTag = activeExit.groupTag,
            nodes = quickNodes,
            workspaceOutbounds = workspaceState.document.outbounds,
            activeSelectedTargetId = workspaceState.activeSelectedTargetId,
            isProbing = isProbing,
            onSelectNode = onSelectQuickNode,
            onSelectWorkspaceOutbound = onSelectWorkspaceOutbound,
            onQuickPasteImport = onQuickPasteImport,
            onProbeGroup = onProbeActiveGroup,
            onOpenProxies = onOpenProxies,
            maxVisibleNodes = 6,
            modifier = mod,
        )
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize().consumeWindowInsets(contentPadding),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(0.dp),
    ) {
        if (!hasAnyOutbound) {
            item(key = "onboarding", contentType = "onboarding") {
                QuickOnboardingCard(
                    onPasteClipboard = onQuickPasteImport,
                    modifier = Modifier.padding(bottom = 16.dp),
                )
            }
        }
        if (running && runtimeHealth.needsAttention) {
            item(key = "runtime_health", contentType = "runtime_health") {
                RuntimeHealthNoticeCard(
                    health = runtimeHealth,
                    onRestartCore = onRestartCore,
                    modifier = Modifier.padding(bottom = 16.dp),
                )
            }
        }
        item(key = "diagnostic_notice", contentType = "diagnostic") {
            AnimatedVisibility(
                visible = diagnostic.isNotEmpty(),
                enter = expandVertically(tween(if (reducedMotion) 0 else 150, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 140)),
                exit = shrinkVertically(tween(if (reducedMotion) 0 else 120, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 110)),
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = ext.wellSurface,
                    modifier = Modifier.fillMaxWidth().padding(bottom = 14.dp),
                ) {
                    Text(
                        text = diagnostic,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    )
                }
            }
        }

        if (isExpanded) {
            item(key = "expanded_overview", contentType = "expanded_overview") {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(28.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Column(modifier = Modifier.weight(1.08f)) {
                        heroSection(Modifier.fillMaxWidth())
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 22.dp),
                            color = ext.hairline,
                        )
                        trafficSection(Modifier.fillMaxWidth())
                    }
                    nodesSection(Modifier.weight(0.92f))
                }
            }
        } else {
            item(key = "section_hero", contentType = "section_hero") {
                heroSection(Modifier.fillMaxWidth().padding(bottom = 18.dp))
            }
            item(key = "divider_hero_traffic", contentType = "divider") {
                HorizontalDivider(color = ext.hairline)
            }
            item(key = "section_traffic", contentType = "section_traffic") {
                trafficSection(Modifier.fillMaxWidth().padding(vertical = 18.dp))
            }
            item(key = "divider_traffic_nodes", contentType = "divider") {
                HorizontalDivider(color = ext.hairline)
            }
            item(key = "section_nodes", contentType = "section_nodes") {
                nodesSection(Modifier.fillMaxWidth().padding(top = 18.dp))
            }
        }
    }
}

@Composable
internal fun QuickOnboardingCard(
    onPasteClipboard: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ext.wellSurface,
        modifier = modifier.fillMaxWidth(),
    ) {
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
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Icon(painterResource(R.drawable.ic_paste), null, Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("导入", maxLines = 1)
            }
        }
    }
}
