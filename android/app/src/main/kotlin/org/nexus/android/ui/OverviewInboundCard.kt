package org.nexus.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Local inbound protocol toggle tiles (`Mixed / HTTP / SOCKS5`), used exclusively inside
 * Settings (`HostSettingsCard`).
 */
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
