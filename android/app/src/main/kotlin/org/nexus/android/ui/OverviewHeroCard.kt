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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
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
    val protocol: String = "",
) {
    val displayLabel: String get() = memberDisplayName.ifBlank { memberName }
    val groupLabel: String get() = formatCanonicalGroupLabel(groupTag, groupDisplayName)
}

internal fun shouldStackHeroHeader(fontScale: Float, isError: Boolean): Boolean =
    fontScale >= 1.4f || isError

/**
 * Full-width Hero Control Card (`16dp` border-first card):
 * - Left circular `60dp` power anchor + middle status dot / bold clickable node / terse subtitle
 * - Embedded concentric `路由模式` segmented bar (`12dp` well -> `9dp` active pill, `>= 48dp` touch target)
 * - Conditional routing scheme quick selector shown ONLY when >= 2 schemes exist
 */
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
    listenSummary: String = "",
    isExpanded: Boolean = false,
    isProbingExit: Boolean = false,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: (String) -> Unit = {},
    onSelectRoutingScheme: (String) -> Unit = {},
    onOpenProxies: () -> Unit,
    onProbeActiveExit: (() -> Unit)? = null,
    onCopyListen: ((String) -> Unit)? = null,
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
        HeroConnectionState.STANDBY -> nxT("已停止", "Stopped")
        HeroConnectionState.STARTING -> nxT("连接中", "Starting")
        HeroConnectionState.CONNECTED -> if (powerSave) nxT("已连接 · 省电", "Connected · Low Power") else nxT("已连接", "Connected")
        HeroConnectionState.DEGRADED -> nxT("线路波动", "Degraded")
        HeroConnectionState.ERROR -> nxT("连接异常", "Error")
    }

    val isDirect = isLive && outboundMode.equals("direct", ignoreCase = true)
    val focalTitle = when {
        isDirect -> nxT("直连", "Direct")
        isLive && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> nxT("未选择", "Unselected")
    }
    val showRtt = isLive && !isDirect && (activeExit.latencyMs >= 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state))
    val customGroup = activeExit.groupLabel.takeIf { it.isNotBlank() && it != "默认" && !it.equals("Default", true) }.orEmpty()
    val protoLabel = activeExit.protocol.trim().uppercase()
    val subLine = when {
        isError && errorDetail.isNotBlank() -> errorDetail
        isDirect -> nxT("直连出口", "Direct egress")
        isExpanded -> buildList {
            if (protoLabel.isNotEmpty()) add(protoLabel)
            if (customGroup.isNotEmpty()) add(customGroup)
        }.joinToString(" · ")
        isLive -> buildList {
            if (protoLabel.isNotEmpty()) add(protoLabel)
            if (uptimeMs > 0L) add(formatDurationClock(uptimeMs))
            if (listenSummary.isNotBlank()) add(listenSummary)
        }.joinToString(" · ")
        else -> listenSummary
    }

    val buttonBgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.primary
        HeroConnectionState.STARTING -> scheme.primaryContainer
        HeroConnectionState.ERROR -> scheme.error
        HeroConnectionState.STANDBY -> ext.wellSurface
    }
    val buttonFgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.onPrimary
        HeroConnectionState.STARTING -> scheme.onPrimaryContainer
        HeroConnectionState.ERROR -> scheme.onError
        HeroConnectionState.STANDBY -> scheme.onSurfaceVariant
    }

    val reducedMotion = isReducedMotionEnabled()
    val animSpec = tween<Color>(if (reducedMotion) 0 else 150, easing = NexusStrongEaseOut)
    val animatedButtonBg = animateColorAsState(buttonBgTarget, animSpec, label = "heroCtaBg").value
    val animatedButtonFg = animateColorAsState(buttonFgTarget, animSpec, label = "heroCtaFg").value

    val circularPowerButton: @Composable () -> Unit = {
        val pwrInteraction = remember { MutableInteractionSource() }
        val actionDesc = when {
            isStarting -> nxT("连接中", "Starting")
            isError -> nxT("重试连接", "Retry connection")
            isLive -> nxT("断开连接", "Disconnect")
            else -> nxT("启动连接", "Connect")
        }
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
            border = if (heroState == HeroConnectionState.STANDBY) BorderStroke(1.25.dp, ext.hairlineStrong) else null,
            modifier = Modifier
                .size(60.dp)
                .tactilePress(pwrInteraction, pressedScale = 0.94f)
                .semantics { contentDescription = actionDesc },
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (isStarting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(24.dp),
                        strokeWidth = 2.4.dp,
                        color = animatedButtonFg,
                    )
                } else {
                    Icon(
                        painter = painterResource(if (isError) R.drawable.ic_refresh else R.drawable.ic_power),
                        contentDescription = null,
                        tint = animatedButtonFg,
                        modifier = Modifier.size(26.dp),
                    )
                }
            }
        }
    }

    val focalBlock: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod
                .clip(RoundedCornerShape(8.dp))
                .clickable(enabled = !isDirect, onClick = onOpenProxies)
                .padding(vertical = 2.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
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
                    color = if (isError) ext.danger else scheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (showRtt && !isExpanded) {
                    val canProbe = onProbeActiveExit != null && !isProbingExit
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .then(
                                if (canProbe) Modifier.clickable(onClickLabel = nxT("测速", "Probe latency")) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onProbeActiveExit()
                                } else Modifier,
                            )
                            .padding(horizontal = 4.dp, vertical = 1.dp),
                    ) {
                        if (isProbingExit) {
                            CircularProgressIndicator(modifier = Modifier.size(12.dp), strokeWidth = 1.6.dp, color = scheme.primary)
                        } else {
                            LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
                        }
                    }
                }
            }

            Text(
                text = focalTitle,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = scheme.onSurface,
                maxLines = if (stackHero) 2 else 1,
                overflow = TextOverflow.Ellipsis,
            )

            if (subLine.isNotEmpty()) {
                val copyableListen = !isExpanded && !isError && !isDirect && listenSummary.isNotBlank() && onCopyListen != null
                Text(
                    text = subLine,
                    style = if (isError) MaterialTheme.typography.bodySmall else NexusNumericStyles.monoBadge,
                    color = if (isError) ext.danger else ext.muted,
                    maxLines = if (isError) 2 else 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = if (copyableListen) {
                        Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(onClickLabel = nxT("复制监听地址", "Copy listen address")) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onCopyListen(listenSummary)
                            }
                            .padding(vertical = 1.dp)
                    } else Modifier,
                )
            }
        }
    }

    val expandedTelemetryColumn: @Composable () -> Unit = {
        Column(
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            if (isLive && !isDirect) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .then(
                            if (onProbeActiveExit != null && !isProbingExit) {
                                Modifier.clickable(onClickLabel = nxT("测速", "Probe latency")) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onProbeActiveExit()
                                }
                            } else Modifier,
                        )
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                ) {
                    if (isProbingExit) {
                        CircularProgressIndicator(modifier = Modifier.size(13.dp), strokeWidth = 1.8.dp, color = scheme.primary)
                    } else {
                        LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
                    }
                }
            }
            if (listenSummary.isNotBlank()) {
                Text(
                    text = listenSummary,
                    style = NexusNumericStyles.monoBadge,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .then(
                            if (onCopyListen != null) Modifier.clickable(onClickLabel = nxT("复制监听地址", "Copy listen address")) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onCopyListen(listenSummary)
                            } else Modifier,
                        )
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                )
            }
            if (isLive && uptimeMs > 0L) {
                Text(
                    text = formatDurationClock(uptimeMs),
                    style = NexusNumericStyles.monoBadge,
                    color = ext.muted,
                    maxLines = 1,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
        }
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ext.cardSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (stackHero) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        circularPowerButton()
                        focalBlock(Modifier.weight(1f))
                    }
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    circularPowerButton()
                    focalBlock(Modifier.weight(1f))
                    if (isExpanded) expandedTelemetryColumn()
                }
            }

            // Embedded Concentric Routing Mode Selector (card 16dp -> well 12dp -> pill 9dp)
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                Text(
                    text = nxT("路由模式", "Routing Mode"),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                )

                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ext.wellSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                    modifier = Modifier.widthIn(max = 360.dp).fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(3.dp),
                        horizontalArrangement = Arrangement.spacedBy(3.dp),
                    ) {
                        EmbeddedModeSegment(
                            label = nxT("规则", "Rule"),
                            selected = !outboundMode.equals("global", true) && !outboundMode.equals("direct", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("rule")
                            },
                            modifier = Modifier.weight(1f),
                        )
                        EmbeddedModeSegment(
                            label = nxT("全局", "Global"),
                            selected = outboundMode.equals("global", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("global")
                            },
                            modifier = Modifier.weight(1f),
                        )
                        EmbeddedModeSegment(
                            label = nxT("直连", "Direct"),
                            selected = outboundMode.equals("direct", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("direct")
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                if (routingSchemes.size > 1) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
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
private fun EmbeddedModeSegment(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(9.dp),
        color = if (selected) scheme.primary else Color.Transparent,
        contentColor = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
        modifier = modifier
            .heightIn(min = 48.dp)
            .semantics {
                this.selected = selected
                role = Role.Tab
            },
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 8.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                color = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
