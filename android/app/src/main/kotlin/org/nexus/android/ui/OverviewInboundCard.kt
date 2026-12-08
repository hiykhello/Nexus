package org.nexus.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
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
        targetValue = if (!active) ext.wellSurface else primary.copy(alpha = if (ext.isDark) 0.18f else 0.11f),
        animationSpec = tween(if (reducedMotion) 0 else 145, easing = NexusStrongEaseOut),
        label = "protoBg",
    ).value
    val borderCol = animateColorAsState(
        targetValue = if (!active) ext.hairline else primary,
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
        shape = RoundedCornerShape(12.dp),
        color = bg,
        border = BorderStroke(if (active) 1.5.dp else 0.75.dp, borderCol),
        modifier = modifier.heightIn(min = 60.dp).tactilePress(interaction, pressedScale = 0.96f),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.size(7.dp).background(dotCol, CircleShape))
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = if (!active) MaterialTheme.colorScheme.onSurface else primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = if (active) ":$port" else "—",
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = if (!active) ext.muted else MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
internal fun InboundListenEditRow(
    label: String,
    draft: String,
    saved: String,
    defaultListen: String,
    onDraftChange: (String) -> Unit,
    onCopy: () -> Unit,
    onResetDefault: () -> Unit,
    onApply: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = draft,
                onValueChange = onDraftChange,
                label = { Text(label) },
                shape = RoundedCornerShape(10.dp),
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                onClick = onCopy,
                modifier = Modifier.minimumInteractiveComponentSize(),
            ) {
                Icon(painterResource(R.drawable.ic_copy), contentDescription = "复制地址", modifier = Modifier.size(18.dp))
            }
            if (draft.trim() != defaultListen || saved.trim() != defaultListen) {
                IconButton(
                    onClick = onResetDefault,
                    modifier = Modifier.minimumInteractiveComponentSize(),
                ) {
                    Icon(painterResource(R.drawable.ic_refresh), contentDescription = "恢复默认端口", modifier = Modifier.size(18.dp))
                }
            }
            OutlinedButton(
                enabled = draft.trim().isNotEmpty() && draft.trim() != saved,
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                modifier = Modifier.heightIn(min = 48.dp),
                onClick = onApply,
            ) {
                Text("应用")
            }
        }
    }
}
