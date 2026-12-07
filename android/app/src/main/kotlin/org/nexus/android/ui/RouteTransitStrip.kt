package org.nexus.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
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
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

internal fun shouldWrapTransitFlow(
    windowSizeClass: NexusWindowSizeClass,
    fontScale: Float,
): Boolean = (windowSizeClass == NexusWindowSizeClass.COMPACT && fontScale >= 1.5f) ||
    (windowSizeClass == NexusWindowSizeClass.MEDIUM && fontScale >= 1.75f)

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
        AndroidRunMode.VPN -> if (firstPort != null) "TUN :$firstPort" else "TUN"
        AndroidRunMode.PROXY_ONLY -> if (firstPort != null) "仅代理 :$firstPort" else "仅代理"
    }
}

internal fun formatTransitRouteSegment(
    outboundMode: String,
    ruleCount: Int,
): String = when (outboundMode.trim().lowercase()) {
    "global" -> "全局"
    "direct" -> "直连"
    else -> if (ruleCount > 0) "规则 · $ruleCount" else "规则"
}

/**
 * Razor-slim single-row clickable transit flow bar (`12dp` `OpticalCard`, `minHeight >= 48dp`):
 * `TUN :10808 › 规则 · 1 › ● HK-01 香港 42ms`
 * Wraps cleanly via `FlowRow` only at large accessibility font scales (`>= 150%` on Compact).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RouteTransitStrip(
    running: Boolean,
    runMode: AndroidRunMode,
    hostSection: AndroidHostSection,
    outboundMode: String,
    ruleCount: Int,
    fakeIpEnabled: Boolean,
    activeTargetTitle: String,
    activeExit: ActiveExitSummary,
    windowSizeClass: NexusWindowSizeClass,
    onOpenInbound: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenExit: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val fontScale = LocalDensity.current.fontScale
    val wrapFlow = shouldWrapTransitFlow(windowSizeClass, fontScale)
    val isExpanded = windowSizeClass == NexusWindowSizeClass.EXPANDED

    val inboundLabel = formatTransitInboundPrimary(runMode, hostSection)
    val routeLabel = formatTransitRouteSegment(outboundMode, ruleCount)
    val modeColor = when (outboundMode.trim().lowercase()) {
        "direct" -> ext.success
        "global" -> ext.warning
        else -> MaterialTheme.colorScheme.primary
    }

    val isDirect = running && outboundMode.equals("direct", ignoreCase = true)
    val exitPrimary = when {
        isDirect -> "直连"
        running && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> "未选择"
    }
    val showLatency = running && !isDirect && (activeExit.latencyMs >= 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state))
    val latencyTier = classifyLatencyTier(activeExit.latencyMs, activeExit.state)
    val latencyText = when {
        !showLatency -> ""
        latencyTier == LatencyTier.FAILED -> "超时"
        latencyTier == LatencyTier.UNPROBED -> ""
        else -> "${activeExit.latencyMs}ms"
    }
    val chevronColor = if (running) ext.success else ext.muted

    fun trigger(action: () -> Unit) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        action()
    }

    val segInbound: @Composable (Modifier) -> Unit = { mod ->
        TransitFlowSegment(
            onClick = { trigger(onOpenInbound) },
            centered = isExpanded && !wrapFlow,
            modifier = mod,
        ) {
            Text(
                text = inboundLabel,
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = if (running) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }

    val segRoute: @Composable (Modifier) -> Unit = { mod ->
        TransitFlowSegment(
            onClick = { trigger(onOpenRouting) },
            centered = isExpanded && !wrapFlow,
            modifier = mod,
        ) {
            Text(
                text = routeLabel,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = modeColor,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
            if (fakeIpEnabled) {
                Box(modifier = Modifier.size(5.dp).background(ext.telemetryDownload, CircleShape))
            }
        }
    }

    val segExit: @Composable (Modifier) -> Unit = { mod ->
        TransitFlowSegment(
            onClick = { trigger(onOpenExit) },
            centered = isExpanded && !wrapFlow,
            modifier = mod,
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(if (running) ext.success else ext.muted, CircleShape),
            )
            Text(
                text = exitPrimary,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = if (wrapFlow) Modifier else Modifier.weight(1f, fill = false),
            )
            if (latencyText.isNotEmpty()) {
                Text(
                    text = latencyText,
                    style = if (latencyTier == LatencyTier.FAILED) MaterialTheme.typography.labelSmall else NexusNumericStyles.monoBadge,
                    fontWeight = FontWeight.Bold,
                    color = latencyTierContentColor(latencyTier, ext),
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        if (wrapFlow) {
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 2.dp),
                horizontalArrangement = Arrangement.spacedBy(2.dp),
                verticalArrangement = Arrangement.spacedBy(0.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                segInbound(Modifier)
                TransitFlowChevron(color = chevronColor)
                segRoute(Modifier)
                TransitFlowChevron(color = chevronColor)
                segExit(Modifier)
            }
        } else if (isExpanded) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                segInbound(Modifier.weight(1f))
                TransitFlowChevron(color = chevronColor)
                segRoute(Modifier.weight(1f))
                TransitFlowChevron(color = chevronColor)
                segExit(Modifier.weight(1.25f))
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                segInbound(Modifier)
                TransitFlowChevron(color = chevronColor)
                segRoute(Modifier)
                TransitFlowChevron(color = chevronColor)
                segExit(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun TransitFlowChevron(color: Color) {
    Text(
        text = "›",
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.Bold,
        color = color,
        maxLines = 1,
        softWrap = false,
    )
}

@Composable
private fun TransitFlowSegment(
    onClick: () -> Unit,
    centered: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable RowScope.() -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(8.dp),
        color = Color.Transparent,
        modifier = modifier.heightIn(min = 48.dp).tactilePress(interaction, pressedScale = 0.97f),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = if (centered) {
                Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally)
            } else {
                Arrangement.spacedBy(5.dp)
            },
            content = content,
        )
    }
}
