package org.nexus.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RoutingSchemeItem
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

enum class HeroConnectionState {
    STANDBY,
    STARTING,
    CONNECTED,
    DEGRADED,
    ERROR,
}

data class ActiveExitSummary(
    val groupTag: String = "",
    val groupDisplayName: String = "",
    val memberName: String = "",
    val memberDisplayName: String = "",
    val latencyMs: Long = -1L,
    val state: String = "unknown",
) {
    val displayLabel: String get() = memberDisplayName.ifBlank { memberName }
    val groupLabel: String get() = formatCanonicalGroupLabel(groupTag, groupDisplayName)
}

internal fun shouldStackHeroHeader(fontScale: Float, isError: Boolean): Boolean =
    fontScale >= 1.4f || isError

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun FiveStateHeroCard(
    heroState: HeroConnectionState,
    powerSave: Boolean,
    uptimeMs: Long,
    activeTargetTitle: String,
    activeExit: ActiveExitSummary,
    routingSchemes: List<RoutingSchemeItem> = emptyList(),
    activeRoutingSchemeId: String = "",
    errorDetail: String,
    outboundMode: String = "rule",
    onStartStop: () -> Unit,
    onSwitchOutboundMode: (String) -> Unit = {},
    onSelectRoutingScheme: (String) -> Unit = {},
    onOpenProxies: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val haptic = LocalHapticFeedback.current
    val fontScale = LocalDensity.current.fontScale
    val isLive = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isStarting = heroState == HeroConnectionState.STARTING
    val isError = heroState == HeroConnectionState.ERROR
    val stackHero = shouldStackHeroHeader(fontScale, isError)

    val dotColor = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.success
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warning
        HeroConnectionState.ERROR -> ext.danger
        HeroConnectionState.STANDBY -> ext.muted
    }

    val statusTitle = when (heroState) {
        HeroConnectionState.STANDBY -> "未连接"
        HeroConnectionState.STARTING -> "连接中"
        HeroConnectionState.CONNECTED -> if (powerSave) "已连接 · 省电" else "已连接"
        HeroConnectionState.DEGRADED -> "线路波动"
        HeroConnectionState.ERROR -> "连接异常"
    }

    val statusColor = when (heroState) {
        HeroConnectionState.DEGRADED, HeroConnectionState.STARTING -> ext.warning
        HeroConnectionState.ERROR -> ext.danger
        else -> scheme.onSurfaceVariant
    }

    val isDirect = isLive && outboundMode.equals("direct", ignoreCase = true)
    val focalTitle = when {
        isDirect -> "直连"
        isLive && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> "未选择"
    }
    val showRtt = isLive && !isDirect && (activeExit.latencyMs >= 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state))

    val buttonLabel = when (heroState) {
        HeroConnectionState.STARTING -> "连接中"
        HeroConnectionState.ERROR -> "重试"
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> "断开"
        HeroConnectionState.STANDBY -> "启动"
    }
    val buttonBgTarget = when (heroState) {
        HeroConnectionState.STANDBY -> scheme.primary
        HeroConnectionState.STARTING -> scheme.primaryContainer
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> ext.wellSurface
        HeroConnectionState.ERROR -> ext.dangerContainer
    }
    val buttonFgTarget = when (heroState) {
        HeroConnectionState.STANDBY -> scheme.onPrimary
        HeroConnectionState.STARTING -> scheme.onPrimaryContainer
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.onSurface
        HeroConnectionState.ERROR -> ext.danger
    }
    val buttonBorder = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> BorderStroke(1.dp, ext.hairlineStrong)
        HeroConnectionState.ERROR -> BorderStroke(1.dp, ext.danger.copy(alpha = 0.45f))
        else -> null
    }

    val reducedMotion = isReducedMotionEnabled()
    val animSpec = tween<androidx.compose.ui.graphics.Color>(if (reducedMotion) 0 else 160, easing = NexusStrongEaseOut)
    val animatedButtonBg = animateColorAsState(buttonBgTarget, animSpec, label = "heroCtaBg").value
    val animatedButtonFg = animateColorAsState(buttonFgTarget, animSpec, label = "heroCtaFg").value

    val headlineBlock: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod
                .clip(RoundedCornerShape(8.dp))
                .clickable(enabled = !isDirect, onClick = onOpenProxies)
                .padding(vertical = 2.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            if (stackHero) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    itemVerticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = focalTitle,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (showRtt) {
                        LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
                    }
                }
            } else {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = focalTitle,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (showRtt) {
                        LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
                    }
                }
            }
            if (isError && errorDetail.isNotBlank()) {
                Text(
                    text = errorDetail,
                    style = MaterialTheme.typography.bodySmall,
                    color = ext.danger,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }

    val actionButton: @Composable (Modifier) -> Unit = { mod ->
        val pwrInteraction = remember { MutableInteractionSource() }
        Surface(
            onClick = {
                if (!isStarting) {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onStartStop()
                }
            },
            enabled = !isStarting,
            interactionSource = pwrInteraction,
            shape = RoundedCornerShape(12.dp),
            color = animatedButtonBg,
            contentColor = animatedButtonFg,
            border = buttonBorder,
            modifier = mod.heightIn(min = 48.dp).tactilePress(pwrInteraction, pressedScale = 0.97f),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 18.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp, Alignment.CenterHorizontally),
            ) {
                if (isStarting) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = animatedButtonFg)
                } else {
                    Icon(
                        painter = painterResource(
                            when {
                                isError -> R.drawable.ic_refresh
                                isLive -> R.drawable.ic_stop
                                else -> R.drawable.ic_play
                            },
                        ),
                        contentDescription = null,
                        tint = animatedButtonFg,
                        modifier = Modifier.size(16.dp),
                    )
                }
                Text(
                    text = buttonLabel,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = animatedButtonFg,
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }

    Column(
        modifier = modifier.fillMaxWidth().padding(top = 4.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (fontScale >= 1.6f) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    itemVerticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        Box(modifier = Modifier.size(8.dp).background(dotColor, CircleShape))
                        Text(
                            text = statusTitle,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = statusColor,
                            maxLines = 1,
                        )
                    }
                    if (isLive && uptimeMs > 0L) {
                        Text(
                            text = formatDurationClock(uptimeMs),
                            style = NexusNumericStyles.monoBadge,
                            color = scheme.onSurfaceVariant,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    Box(modifier = Modifier.size(8.dp).background(dotColor, CircleShape))
                    Text(
                        text = statusTitle,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = statusColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (isLive && uptimeMs > 0L) {
                        Text(
                            text = formatDurationClock(uptimeMs),
                            style = NexusNumericStyles.monoBadge,
                            color = scheme.onSurfaceVariant,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }
            }

            if (stackHero) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    headlineBlock(Modifier.fillMaxWidth())
                    actionButton(Modifier.fillMaxWidth())
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    headlineBlock(Modifier.weight(1f))
                    actionButton(Modifier)
                }
            }
        }

        OpticalSegmentedControl(
            options = listOf("rule" to "规则", "global" to "全局", "direct" to "直连"),
            selectedKey = outboundMode,
            onSelect = onSwitchOutboundMode,
            modifier = Modifier.fillMaxWidth(),
        )

        if (routingSchemes.size > 1) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("路由方案", style = MaterialTheme.typography.labelSmall, color = scheme.onSurfaceVariant)
                routingSchemes.forEach { sc ->
                    EditorChoiceChip(
                        label = sc.name,
                        selected = sc.id == activeRoutingSchemeId,
                        onClick = { onSelectRoutingScheme(sc.id) },
                    )
                }
            }
        }
    }
}
