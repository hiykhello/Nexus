package org.nexus.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.RoutingSchemeItem
import org.nexus.android.bridge.workspace.SubscriptionItem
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
    val groupLabel: String get() = groupDisplayName.ifBlank { groupTag }
}

@Composable
internal fun FiveStateHeroCard(
    heroState: HeroConnectionState,
    powerSave: Boolean,
    uptimeMs: Long,
    activeTargetTitle: String,
    activeExit: ActiveExitSummary,
    primarySub: SubscriptionItem? = null,
    outboundCount: Int = 0,
    routingSchemes: List<RoutingSchemeItem> = emptyList(),
    activeRoutingSchemeId: String = "",
    errorDetail: String,
    outboundMode: String = "rule",
    runMode: AndroidRunMode = AndroidRunMode.VPN,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: (String) -> Unit = {},
    onSelectRoutingScheme: (String) -> Unit = {},
    onOpenProxies: () -> Unit,
    onOpenSubs: () -> Unit = onOpenProxies,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val isLive = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isStarting = heroState == HeroConnectionState.STARTING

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

    val buttonTitle = when (heroState) {
        HeroConnectionState.STARTING -> "连接中…"
        HeroConnectionState.ERROR -> errorDetail.ifEmpty { "连接失败" }
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED ->
            if (runMode == AndroidRunMode.VPN) "TUN 运行中" else "代理运行中"
        HeroConnectionState.STANDBY -> "启动"
    }

    val buttonActionLabel = when {
        isStarting || heroState == HeroConnectionState.STANDBY -> ""
        heroState == HeroConnectionState.ERROR -> "重试"
        else -> "断开"
    }

    val buttonBg = when {
        isStarting -> Color(0xFF2563EB).copy(alpha = 0.76f)
        heroState == HeroConnectionState.ERROR -> Color(0xFFDC2626)
        isLive -> Color(0xFF059669)
        else -> Color(0xFF2563EB)
    }

    val isDirect = isLive && outboundMode == "direct"
    val exitName = when {
        isDirect -> "直连"
        isLive && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> "未选择"
    }

    val reducedMotion = isReducedMotionEnabled()
    val animatedButtonBg = animateColorAsState(
        targetValue = buttonBg,
        animationSpec = tween(if (reducedMotion) 0 else 180, easing = NexusStrongEaseOut),
        label = "ctaBg",
    ).value

    OpticalCard(cornerRadius = 12.dp) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(modifier = Modifier.size(9.dp).background(dotColor, CircleShape))
                Text(
                    text = statusTitle,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = if (isLive && uptimeMs > 0L) formatDurationClock(uptimeMs) else "00:00:00",
                    style = NexusNumericStyles.monoBadge,
                    color = if (isLive) ext.success else ext.muted,
                    maxLines = 1,
                    softWrap = false,
                )
            }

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
                shape = RoundedCornerShape(10.dp),
                color = animatedButtonBg,
                contentColor = Color.White,
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).tactilePress(pwrInteraction, pressedScale = 0.98f),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 13.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (isStarting) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.2.dp, color = Color.White)
                    } else {
                        Icon(
                            painter = painterResource(
                                when {
                                    heroState == HeroConnectionState.ERROR -> R.drawable.ic_refresh
                                    isLive -> R.drawable.ic_stop
                                    else -> R.drawable.ic_play
                                },
                            ),
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                    Text(
                        text = buttonTitle,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (buttonActionLabel.isNotEmpty()) {
                        Text(
                            text = buttonActionLabel,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = Color.White.copy(alpha = 0.90f),
                            maxLines = 1,
                            softWrap = false,
                        )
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
                    Text("路由方案", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    routingSchemes.forEach { sc ->
                        EditorChoiceChip(
                            label = sc.name,
                            selected = sc.id == activeRoutingSchemeId,
                            onClick = { onSelectRoutingScheme(sc.id) },
                        )
                    }
                }
            }

            Surface(
                onClick = onOpenProxies,
                shape = RoundedCornerShape(8.dp),
                color = ext.wellSurface,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "当前出口",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = exitName,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (!isDirect && activeExit.latencyMs > 0L) {
                        LatencyReadoutText(activeExit.latencyMs, activeExit.state)
                    }
                    Icon(painterResource(R.drawable.ic_chevron_right), null, tint = ext.muted, modifier = Modifier.size(16.dp))
                }
            }

            if (primarySub != null && primarySub.usage.hasQuota) {
                val used = primarySub.usage.usedBytes
                val total = primarySub.usage.totalBytes.coerceAtLeast(1L)
                val rem = (total - used).coerceAtLeast(0L)
                val ratio = (used.toDouble() / total.toDouble()).toFloat()
                val quotaColor = when {
                    ratio >= 0.90f -> ext.danger
                    ratio >= 0.75f -> ext.warning
                    else -> ext.success
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onOpenSubs)
                        .padding(horizontal = 2.dp, vertical = 2.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = primarySub.displayName,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = "${formatCompactQuotaBytes(used)} / ${formatCompactQuotaBytes(total)}",
                            style = NexusNumericStyles.monoBadge,
                            color = quotaColor,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                    NexusProportionBar(used, rem, quotaColor, ext.insetSurface)
                }
            }
        }
    }
}
