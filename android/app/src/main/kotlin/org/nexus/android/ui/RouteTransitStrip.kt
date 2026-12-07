package org.nexus.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

internal fun shouldUseCompactTransitGrid(
    windowSizeClass: NexusWindowSizeClass,
    fontScale: Float,
): Boolean = windowSizeClass == NexusWindowSizeClass.COMPACT ||
    (windowSizeClass == NexusWindowSizeClass.MEDIUM && fontScale >= 1.5f)

internal fun formatTransitInboundPrimary(
    runMode: AndroidRunMode,
    hostSection: AndroidHostSection,
): String {
    val firstPort = when {
        hostSection.enableLocalProxy -> AndroidHostConfig.parseHostPort(hostSection.localListen)?.second ?: 10808
        hostSection.enableHttp -> AndroidHostConfig.parseHostPort(hostSection.httpListen)?.second ?: 10809
        hostSection.enableSocks -> AndroidHostConfig.parseHostPort(hostSection.socksListen)?.second ?: 10806
        else -> null
    }
    return when (runMode) {
        AndroidRunMode.VPN -> if (firstPort != null) "TUN · :$firstPort" else "TUN"
        AndroidRunMode.PROXY_ONLY -> if (firstPort != null) "代理 :$firstPort" else "仅代理"
    }
}

internal fun formatTransitInboundSub(
    perAppMode: AndroidPerAppMode,
    excludedCount: Int,
    bypassLan: Boolean,
    allowLan: Boolean,
): String = when {
    perAppMode == AndroidPerAppMode.INCLUDE -> "仅代理 $excludedCount 应用"
    perAppMode == AndroidPerAppMode.EXCLUDE && excludedCount > 0 -> "绕过 $excludedCount 应用"
    allowLan -> "允许局域网"
    bypassLan -> "绕过局域网"
    else -> "仅本机"
}

internal fun formatTransitRouteMode(outboundMode: String): String = when (outboundMode.trim().lowercase()) {
    "global" -> "全局"
    "direct" -> "直连"
    else -> "规则"
}

/**
 * Signature Move #1 — Live Route Transit Strip (`12dp` single flat-matte card, zero nested borders):
 * - 4 clickable live stages: `入口` -> `路由引擎` -> `当前出口` -> `实时速率`
 * - Static Signal Emerald `›` chevrons when live (`0ms` state switch, zero infinite animations)
 * - `2×2` grid (`minHeight >= 54dp`) on Compact or Medium with `fontScale >= 1.5f`;
 *   full-width horizontal 4-stage bar on Medium (`< 1.5f`) and Expanded tablets
 */
@Composable
internal fun RouteTransitStrip(
    running: Boolean,
    runMode: AndroidRunMode,
    hostSection: AndroidHostSection,
    perAppMode: AndroidPerAppMode,
    excludedCount: Int,
    bypassLan: Boolean,
    outboundMode: String,
    ruleCount: Int,
    fakeIpEnabled: Boolean,
    activeTargetTitle: String,
    activeExit: ActiveExitSummary,
    downloadRateBps: Long,
    uploadRateBps: Long,
    activeSessions: Long,
    windowSizeClass: NexusWindowSizeClass,
    onOpenInbound: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenExit: () -> Unit,
    onOpenTraffic: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val fontScale = LocalDensity.current.fontScale
    val compactGrid = shouldUseCompactTransitGrid(windowSizeClass, fontScale)
    val singleColumnStack = windowSizeClass == NexusWindowSizeClass.COMPACT && fontScale >= 1.75f

    val inboundPrimary = formatTransitInboundPrimary(runMode, hostSection)
    val inboundSub = formatTransitInboundSub(perAppMode, excludedCount, bypassLan, hostSection.allowLan)

    val modeLabel = formatTransitRouteMode(outboundMode)
    val modeColor = when (outboundMode.trim().lowercase()) {
        "direct" -> ext.success
        "global" -> ext.warning
        else -> MaterialTheme.colorScheme.primary
    }
    val routeSub = buildString {
        append("$ruleCount 条")
        if (fakeIpEnabled) append(" · FakeIP")
    }

    val isDirect = running && outboundMode.equals("direct", ignoreCase = true)
    val exitPrimary = when {
        isDirect -> "直连"
        running && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> "未选择"
    }
    val showLatency = running && !isDirect && (activeExit.latencyMs >= 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state))
    val rateDown = formatTrafficRate(if (running) downloadRateBps else 0L)
    val rateUp = formatTrafficRate(if (running) uploadRateBps else 0L)
    val chevronColor = if (running) ext.success else ext.muted

    fun trigger(action: () -> Unit) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        action()
    }

    val stageInbound: @Composable (Modifier) -> Unit = { mod ->
        TransitStageCell(
            stageLabel = "入口",
            onClick = { trigger(onOpenInbound) },
            modifier = mod,
        ) {
            Text(
                text = inboundPrimary,
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = if (running) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = inboundSub,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }

    val stageRoute: @Composable (Modifier) -> Unit = { mod ->
        TransitStageCell(
            stageLabel = "路由引擎",
            onClick = { trigger(onOpenRouting) },
            modifier = mod,
        ) {
            Text(
                text = modeLabel,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = modeColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = routeSub,
                style = NexusNumericStyles.monoBadge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }

    val stageExit: @Composable (Modifier) -> Unit = { mod ->
        TransitStageCell(
            stageLabel = "当前出口",
            leadingDotColor = if (running) ext.success else ext.muted,
            onClick = { trigger(onOpenExit) },
            modifier = mod,
        ) {
            Text(
                text = exitPrimary,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (showLatency) {
                LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
            } else {
                Text(
                    text = if (isDirect) "直连出站" else "待机",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (isDirect) ext.success else ext.muted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }

    val stageRate: @Composable (Modifier) -> Unit = { mod ->
        TransitStageCell(
            stageLabel = if (running && activeSessions > 0L) "实时速率 · $activeSessions" else "实时速率",
            onClick = { trigger(onOpenTraffic) },
            modifier = mod,
        ) {
            Text(
                text = "↓ $rateDown",
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = ext.telemetryDownload,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = "↑ $rateUp",
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = ext.telemetryUpload,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        if (singleColumnStack) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                stageInbound(Modifier.fillMaxWidth())
                stageRoute(Modifier.fillMaxWidth())
                stageExit(Modifier.fillMaxWidth())
                stageRate(Modifier.fillMaxWidth())
            }
        } else if (compactGrid) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    stageInbound(Modifier.weight(1f))
                    stageRoute(Modifier.weight(1f))
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    stageExit(Modifier.weight(1f))
                    stageRate(Modifier.weight(1f))
                }
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                stageInbound(Modifier.weight(1f))
                TransitStageChevron(color = chevronColor)
                stageRoute(Modifier.weight(1f))
                TransitStageChevron(color = chevronColor)
                stageExit(Modifier.weight(1.15f))
                TransitStageChevron(color = chevronColor)
                stageRate(Modifier.weight(1.05f))
            }
        }
    }
}

@Composable
private fun TransitStageChevron(color: Color) {
    Text(
        text = "›",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
        color = color,
        maxLines = 1,
        softWrap = false,
    )
}

@Composable
private fun TransitStageCell(
    stageLabel: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    leadingDotColor: Color? = null,
    content: @Composable () -> Unit,
) {
    val ext = NexusTheme.colors
    val interaction = remember { MutableInteractionSource() }
    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(8.dp),
        color = ext.wellSurface,
        modifier = modifier.heightIn(min = 56.dp).tactilePress(interaction, pressedScale = 0.98f),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                if (leadingDotColor != null) {
                    Box(modifier = Modifier.size(6.dp).background(leadingDotColor, CircleShape))
                }
                Text(
                    text = stageLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            content()
        }
    }
}
