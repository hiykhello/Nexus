package org.nexus.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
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
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Overview Inbounds Card (`12dp` single-level Card Console container):
 * - 3-Column independent `Mixed / HTTP / SOCKS5` quick toggle tiles
 * - Compact Listen Scope / MTU / Split-App summary row (opens Split-App)
 * - Concise action row (`分应用` + `清理缓存`)
 */
@Composable
internal fun TrafficSplitCard(
    running: Boolean,
    excludedCount: Int,
    perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    localListen: String = "127.0.0.1:10808",
    tunMtu: Int = 1400,
    diagnostic: String,
    onClearCache: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onOpenConfig: () -> Unit = {},
    onOpenDiagnostics: (() -> Unit)? = null,
    hostSection: AndroidHostSection = AndroidHostSection(localListen = localListen, tunMtu = tunMtu),
    onUpdateHostSection: ((AndroidHostSection) -> Unit)? = null,
    compactLayout: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val reducedMotion = isReducedMotionEnabled()
    val summaryText = buildString {
        if (hostSection.allowLan) append("LAN · ")
        append("MTU $tunMtu")
        when (perAppMode) {
            AndroidPerAppMode.EXCLUDE -> if (excludedCount > 0) append(" · 绕过 $excludedCount")
            AndroidPerAppMode.INCLUDE -> append(" · 仅代理 $excludedCount")
            AndroidPerAppMode.OFF -> Unit
        }
    }
    val mixedPort = AndroidHostConfig.parseHostPort(hostSection.localListen)?.second ?: 10808
    val httpPort = AndroidHostConfig.parseHostPort(hostSection.httpListen)?.second ?: 10809
    val socksPort = AndroidHostConfig.parseHostPort(hostSection.socksListen)?.second ?: 10806

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "入站",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Row(
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onOpenDiagnostics ?: onOpenConfig)
                        .padding(horizontal = 4.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (onOpenDiagnostics != null) "诊断" else "设置",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Icon(painterResource(R.drawable.ic_chevron_right), null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(15.dp))
                }
            }

            InboundProtoTilesGrid(
                compact = compactLayout,
                mixedPort = mixedPort,
                mixedActive = hostSection.enableLocalProxy,
                httpPort = httpPort,
                httpActive = hostSection.enableHttp,
                socksPort = socksPort,
                socksActive = hostSection.enableSocks,
                live = running,
                onToggleMixed = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    if (onUpdateHostSection != null) {
                        onUpdateHostSection(hostSection.copy(enableLocalProxy = !hostSection.enableLocalProxy))
                    } else {
                        onOpenConfig()
                    }
                },
                onToggleHttp = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    if (onUpdateHostSection != null) {
                        onUpdateHostSection(hostSection.copy(enableHttp = !hostSection.enableHttp))
                    } else {
                        onOpenConfig()
                    }
                },
                onToggleSocks = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    if (onUpdateHostSection != null) {
                        onUpdateHostSection(hostSection.copy(enableSocks = !hostSection.enableSocks))
                    } else {
                        onOpenConfig()
                    }
                },
            )

            Surface(
                onClick = onOpenSplitTunnel,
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
                        text = summaryText,
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Icon(painterResource(R.drawable.ic_chevron_right), null, tint = ext.muted, modifier = Modifier.size(16.dp))
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                QuickActionWellButton(
                    label = "分应用",
                    enabled = true,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onOpenSplitTunnel()
                    },
                    modifier = Modifier.weight(1f),
                )
                QuickActionWellButton(
                    label = "清理缓存",
                    enabled = running,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onClearCache()
                    },
                    modifier = Modifier.weight(1f),
                )
            }

            AnimatedVisibility(
                visible = diagnostic.isNotEmpty(),
                enter = expandVertically(tween(if (reducedMotion) 0 else 160, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 160)),
                exit = shrinkVertically(tween(if (reducedMotion) 0 else 120, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 120)),
            ) {
                Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = diagnostic,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }
        }
    }
}

@Composable
internal fun InboundProtoTilesGrid(
    compact: Boolean,
    mixedPort: Int,
    mixedActive: Boolean,
    httpPort: Int,
    httpActive: Boolean,
    socksPort: Int,
    socksActive: Boolean,
    onToggleMixed: () -> Unit,
    onToggleHttp: () -> Unit,
    onToggleSocks: () -> Unit,
    live: Boolean = true,
) {
    val stackVertical = compact && LocalDensity.current.fontScale >= 1.5f
    if (stackVertical) {
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            AndroidInboundProtoTile("Mixed", mixedPort, mixedActive, onToggleMixed, Modifier.fillMaxWidth(), live)
            AndroidInboundProtoTile("HTTP", httpPort, httpActive, onToggleHttp, Modifier.fillMaxWidth(), live)
            AndroidInboundProtoTile("SOCKS5", socksPort, socksActive, onToggleSocks, Modifier.fillMaxWidth(), live)
        }
    } else {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AndroidInboundProtoTile("Mixed", mixedPort, mixedActive, onToggleMixed, Modifier.weight(1f), live)
            AndroidInboundProtoTile("HTTP", httpPort, httpActive, onToggleHttp, Modifier.weight(1f), live)
            AndroidInboundProtoTile("SOCKS5", socksPort, socksActive, onToggleSocks, Modifier.weight(1f), live)
        }
    }
}

@Composable
internal fun AndroidInboundProtoTile(
    title: String,
    port: Int,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    live: Boolean = true,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val interaction = remember { MutableInteractionSource() }
    val reducedMotion = isReducedMotionEnabled()
    val bg = animateColorAsState(
        targetValue = when {
            !active -> ext.wellSurface
            live -> ext.successContainer
            else -> primary.copy(alpha = if (ext.isDark) 0.18f else 0.09f)
        },
        animationSpec = tween(if (reducedMotion) 0 else 145, easing = NexusStrongEaseOut),
        label = "protoBg",
    ).value
    val borderCol = animateColorAsState(
        targetValue = when {
            !active -> ext.hairline
            live -> ext.success.copy(alpha = 0.65f)
            else -> primary.copy(alpha = 0.72f)
        },
        animationSpec = tween(if (reducedMotion) 0 else 145, easing = NexusStrongEaseOut),
        label = "protoBorder",
    ).value
    val dotCol = animateColorAsState(
        targetValue = when {
            !active -> ext.muted
            live -> ext.success
            else -> primary
        },
        animationSpec = tween(if (reducedMotion) 0 else 145, easing = NexusStrongEaseOut),
        label = "protoDot",
    ).value

    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(8.dp),
        color = bg,
        border = if (active) BorderStroke(1.dp, borderCol) else null,
        modifier = modifier.heightIn(min = 52.dp).tactilePress(interaction, pressedScale = 0.96f),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Box(modifier = Modifier.size(7.dp).background(dotCol, CircleShape))
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = if (!active) MaterialTheme.colorScheme.onSurface else if (live) ext.success else primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = if (active) ":$port" else "—",
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = if (!active) ext.muted else if (live) ext.success else primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun QuickActionWellButton(
    label: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier,
) {
    val ext = NexusTheme.colors
    val interaction = remember { MutableInteractionSource() }
    Surface(
        onClick = onClick,
        enabled = enabled,
        interactionSource = interaction,
        shape = RoundedCornerShape(8.dp),
        color = ext.wellSurface,
        modifier = modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).tactilePress(interaction, pressedScale = 0.97f),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = if (enabled) MaterialTheme.colorScheme.primary else ext.muted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
