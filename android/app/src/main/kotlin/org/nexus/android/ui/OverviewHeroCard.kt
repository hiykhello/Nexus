package org.nexus.android.ui

import androidx.annotation.DrawableRes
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
import androidx.compose.foundation.layout.offset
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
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

    val statusPillBg = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.successContainer
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warningContainer
        HeroConnectionState.ERROR -> ext.dangerContainer
        HeroConnectionState.STANDBY -> ext.wellSurface
    }

    val statusPillFg = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.success
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warning
        HeroConnectionState.ERROR -> ext.danger
        HeroConnectionState.STANDBY -> scheme.onSurfaceVariant
    }

    val statusTitle = when (heroState) {
        HeroConnectionState.STANDBY -> "未连接"
        HeroConnectionState.STARTING -> "连接中"
        HeroConnectionState.CONNECTED -> buildString {
            append(if (powerSave) "省电" else "已连接")
            if (uptimeMs > 0L) append(" · ${formatDurationClock(uptimeMs)}")
        }
        HeroConnectionState.DEGRADED -> "线路波动"
        HeroConnectionState.ERROR -> "连接异常"
    }

    val isDirect = isLive && outboundMode.equals("direct", ignoreCase = true)
    val focalTitle = when {
        isDirect -> "直连"
        isLive && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> "未选择"
    }
    val showRtt = isLive && !isDirect && (activeExit.latencyMs >= 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state))

    val buttonBgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.primary
        HeroConnectionState.STARTING -> scheme.primaryContainer
        HeroConnectionState.ERROR -> ext.danger
        HeroConnectionState.STANDBY -> ext.cardSurface
    }
    val buttonFgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.onPrimary
        HeroConnectionState.STARTING -> scheme.onPrimaryContainer
        HeroConnectionState.ERROR -> Color.White
        HeroConnectionState.STANDBY -> scheme.primary
    }
    val haloColor = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.primary.copy(alpha = if (ext.isDark) 0.22f else 0.14f)
        HeroConnectionState.ERROR -> ext.danger.copy(alpha = 0.18f)
        else -> ext.wellSurface
    }
    val backdropMotif = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.primary.copy(alpha = if (ext.isDark) 0.11f else 0.08f)
        HeroConnectionState.ERROR -> ext.dangerContainer
        else -> ext.wellSurface.copy(alpha = 0.85f)
    }

    val reducedMotion = isReducedMotionEnabled()
    val animSpec = tween<Color>(if (reducedMotion) 0 else 160, easing = NexusStrongEaseOut)
    val animatedButtonBg = animateColorAsState(buttonBgTarget, animSpec, label = "heroCtaBg").value
    val animatedButtonFg = animateColorAsState(buttonFgTarget, animSpec, label = "heroCtaFg").value

    val statusPill: @Composable () -> Unit = {
        Surface(
            shape = RoundedCornerShape(999.dp),
            color = statusPillBg,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Box(modifier = Modifier.size(7.dp).background(dotColor, CircleShape))
                Text(
                    text = statusTitle,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = statusPillFg,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }

    val headlineBlock: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod
                .clip(RoundedCornerShape(12.dp))
                .clickable(enabled = !isDirect, onClick = onOpenProxies)
                .padding(vertical = 2.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = focalTitle,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.ExtraBold,
                color = scheme.onSurface,
                maxLines = if (stackHero) 2 else 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (showRtt) {
                val tier = classifyLatencyTier(activeExit.latencyMs, activeExit.state)
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = latencyTierContainerColor(tier, ext),
                ) {
                    LatencyReadoutText(
                        latencyMs = activeExit.latencyMs,
                        state = activeExit.state,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                    )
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

    val circularPowerButton: @Composable () -> Unit = {
        val pwrInteraction = remember { MutableInteractionSource() }
        val actionDesc = when {
            isStarting -> "连接中"
            isError -> "重试"
            isLive -> "断开"
            else -> "启动"
        }
        Box(
            modifier = Modifier
                .size(84.dp)
                .background(haloColor, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                onClick = {
                    if (!isStarting) {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onStartStop()
                    }
                },
                enabled = !isStarting,
                interactionSource = pwrInteraction,
                shape = CircleShape,
                color = animatedButtonBg,
                contentColor = animatedButtonFg,
                border = if (heroState == HeroConnectionState.STANDBY) BorderStroke(1.dp, ext.hairlineStrong) else null,
                modifier = Modifier
                    .size(70.dp)
                    .tactilePress(pwrInteraction, pressedScale = 0.93f)
                    .semantics { contentDescription = actionDesc },
            ) {
                Box(contentAlignment = Alignment.Center) {
                    if (isStarting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(26.dp),
                            strokeWidth = 2.6.dp,
                            color = animatedButtonFg,
                        )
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
                            modifier = Modifier.size(28.dp),
                        )
                    }
                }
            }
        }
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // FlClash Bento Card 1: CurrentOutboundCard with Circular Start/Stop Hero Toggle
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = ext.cardSurface,
            border = BorderStroke(0.5.dp, ext.hairline),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(28.dp)),
            ) {
                Box(
                    modifier = Modifier
                        .matchParentSize()
                        .clip(RoundedCornerShape(28.dp)),
                ) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .offset(x = 46.dp, y = (-42).dp)
                            .size(168.dp)
                            .background(backdropMotif, CircleShape),
                    )
                }
                if (stackHero) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        statusPill()
                        headlineBlock(Modifier.fillMaxWidth())
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            circularPowerButton()
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            statusPill()
                            headlineBlock(Modifier.fillMaxWidth())
                        }
                        circularPowerButton()
                    }
                }
            }
        }

        // FlClash Bento Card 2: Concentric Outbound Mode Card
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = ext.cardSurface,
            border = BorderStroke(0.5.dp, ext.hairline),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FlModeTile(
                        iconRes = R.drawable.ic_rule,
                        label = "规则",
                        selected = !outboundMode.equals("global", true) && !outboundMode.equals("direct", true),
                        compactText = fontScale >= 1.5f,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSwitchOutboundMode("rule")
                        },
                        modifier = Modifier.weight(1f),
                    )
                    FlModeTile(
                        iconRes = R.drawable.ic_nav_groups,
                        label = "全局",
                        selected = outboundMode.equals("global", true),
                        compactText = fontScale >= 1.5f,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSwitchOutboundMode("global")
                        },
                        modifier = Modifier.weight(1f),
                    )
                    FlModeTile(
                        iconRes = R.drawable.ic_nav_connections,
                        label = "直连",
                        selected = outboundMode.equals("direct", true),
                        compactText = fontScale >= 1.5f,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSwitchOutboundMode("direct")
                        },
                        modifier = Modifier.weight(1f),
                    )
                }

                if (routingSchemes.size > 1) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(horizontal = 8.dp, vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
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
    }
}

@Composable
private fun FlModeTile(
    @DrawableRes iconRes: Int,
    label: String,
    selected: Boolean,
    compactText: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val bg = if (selected) scheme.primary else ext.wellSurface
    val fg = if (selected) scheme.onPrimary else scheme.onSurfaceVariant
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(18.dp),
        color = bg,
        contentColor = fg,
        modifier = modifier.heightIn(min = 52.dp),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(3.dp, Alignment.CenterVertically),
        ) {
            if (!compactText) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(18.dp),
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                color = fg,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
