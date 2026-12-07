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
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> "断开"
        HeroConnectionState.STANDBY -> "启动"
    }

    val buttonActionLabel = when (heroState) {
        HeroConnectionState.ERROR -> "重试"
        else -> ""
    }

    val buttonBg = when {
        isStarting -> Color(0xFF1E40AF)
        heroState == HeroConnectionState.ERROR -> Color(0xFFB91C1C)
        isLive -> Color(0xFF047857)
        else -> Color(0xFF1D4ED8)
    }

    val secondaryCueColor = when {
        heroState == HeroConnectionState.ERROR -> Color(0xFFFEE2E2)
        isLive -> Color(0xFFD1FAE5)
        else -> Color(0xFFDBEAFE)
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
                if (isLive && uptimeMs > 0L) {
                    Text(
                        text = formatDurationClock(uptimeMs),
                        style = NexusNumericStyles.monoBadge,
                        color = ext.success,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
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
                    horizontalArrangement = if (buttonActionLabel.isEmpty()) {
                        Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally)
                    } else {
                        Arrangement.spacedBy(10.dp)
                    },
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
                        modifier = if (buttonActionLabel.isEmpty()) Modifier.weight(1f, fill = false) else Modifier.weight(1f),
                    )
                    if (buttonActionLabel.isNotEmpty()) {
                        Text(
                            text = buttonActionLabel,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = secondaryCueColor,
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

            if (primarySub != null && primarySub.usage.hasQuota) {
                val used = primarySub.usage.usedBytes
                val total = primarySub.usage.totalBytes.coerceAtLeast(1L)
                val rem = (total - used).coerceAtLeast(0L)
                val quotaColor = quotaTierColor(classifyQuotaTier(used, total), ext)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onOpenSubs)
                        .padding(horizontal = 4.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterVertically),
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
