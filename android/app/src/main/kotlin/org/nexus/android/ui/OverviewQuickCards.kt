package org.nexus.android.ui

import android.content.ClipboardManager
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

@Composable
internal fun LatencyReadoutText(
    latencyMs: Long,
    state: String,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val tier = classifyLatencyTier(latencyMs, state)
    val color = latencyTierContentColor(tier, ext)
    val isFailed = tier == LatencyTier.FAILED
    Text(
        text = when (tier) {
            LatencyTier.FAILED -> "超时"
            LatencyTier.UNPROBED -> "--"
            else -> "$latencyMs ms"
        },
        style = if (isFailed) MaterialTheme.typography.labelSmall else NexusNumericStyles.monoBadge,
        fontWeight = FontWeight.Bold,
        color = color,
        maxLines = 1,
        softWrap = false,
        textAlign = TextAlign.End,
        modifier = modifier,
    )
}

internal fun shortOutboundBadge(ob: WorkspaceOutbound): String {
    val p = ob.node.protocol.lowercase()
    if (ob.kind == OutboundKind.CUSTOM_KDL && p.isBlank()) return "自定义"
    return when (p) {
        "hysteria2" -> "HY2"
        "shadowsocks" -> "SS"
        "shadowtls" -> "STLS"
        "wireguard" -> "WG"
        "tailscale" -> "TS"
        "openvpn-client", "openvpn" -> "OVPN"
        "openconnect" -> "OC"
        "masque-client" -> "MASQUE"
        "snell" -> when (ob.node.extra.snellVersion) {
            6 -> "SNELL6"
            4 -> "SNELL4"
            else -> "SNELL"
        }
        "http-connect", "http" -> "HTTP"
        "" -> "节点"
        else -> p.uppercase()
    }
}

internal fun formatNodeTransportSummary(n: NodeConfig): String = when (n.protocol.lowercase()) {
    "wireguard" -> "mtu ${n.extra.wgMtu.takeIf { it > 0 } ?: 1420}"
    "tailscale" -> buildString {
        append("tailscale")
        if (n.extra.tsExitNode.isNotBlank()) append(" · exit:${n.extra.tsExitNode}")
    }
    "openvpn-client", "openvpn" -> buildString {
        append(n.extra.ovpnTransport.ifBlank { "udp" })
        if (n.extra.ovpnCipher.isNotBlank()) append(" · ${n.extra.ovpnCipher}")
    }
    "openconnect" -> if (n.extra.ocDtls) "dtls+tls" else "tls"
    "masque-client" -> "connect-ip"
    "masque" -> "h3 · ${n.extra.masqueMode.ifBlank { "connect-udp" }}"
    "shadowtls" -> if (n.extra.shadowtlsStrictTls13) "tls1.3" else "tls"
    "tor" -> "socks5 · onion"
    "hysteria2" -> buildString {
        append("quic+tls")
        if (n.extra.hy2Ports.isNotEmpty()) append(" · hop:${n.extra.hy2Ports}")
        if (n.extra.hy2SalamanderPassword.isNotEmpty()) append(" · obfs")
    }
    "tuic" -> "quic+tls · ${n.extra.tuicCongestionControl.ifBlank { "bbr" }}"
    "ssh" -> "ssh"
    "naive" -> "${n.extra.naiveProtocol.ifBlank { "h2" }}+tls"
    "shadowsocks" -> buildString {
        append(n.method.ifBlank { "aead" })
        if (n.multiplex.enabled) append("+${n.multiplex.protocol.ifBlank { "mux" }}")
    }
    "snell" -> buildString {
        val ver = n.extra.snellVersion.takeIf { it > 0 } ?: 4
        append("v$ver")
        if (ver == 6 && n.extra.snellMode.isNotBlank()) append(" · ${n.extra.snellMode}")
        else if (n.extra.snellObfs.isNotEmpty() && n.extra.snellObfs != "none") append("+${n.extra.snellObfs}")
    }
    else -> {
        val tr = n.transport.type.ifBlank { "tcp" }
        val tls = when {
            n.tls.realityPublicKey.isNotEmpty() -> "+reality"
            n.tls.enabled -> "+tls"
            else -> ""
        }
        val vision = if (n.flow.isNotEmpty()) "+vision" else ""
        val pq = if (n.tls.keyExchange.contains("mlkem")) "+pq" else ""
        val mux = if (n.multiplex.enabled) "+${n.multiplex.protocol.ifBlank { "mux" }}" else ""
        val frag = if (n.tls.fragment || n.tls.recordFragment) "+frag" else ""
        "$tr$tls$vision$pq$mux$frag"
    }
}

internal fun shortOutboundEndpoint(ob: WorkspaceOutbound): String {
    if (ob.node.server.isNotBlank()) {
        return "${ob.node.server}:${ob.node.port} · ${formatNodeTransportSummary(ob.node)}"
    }
    if (ob.node.protocol.equals("tailscale", ignoreCase = true)) {
        val host = ob.node.extra.tsHostname.ifBlank { ob.node.extra.tsControlUrl.ifBlank { "tailscale" } }
        return "$host · ${formatNodeTransportSummary(ob.node)}"
    }
    return if (ob.kind == OutboundKind.CUSTOM_KDL) "自定义出站" else formatNodeTransportSummary(ob.node)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun QuickNodesCarouselCard(
    running: Boolean,
    groupTag: String,
    nodes: List<OutboundMemberSnapshot>,
    workspaceOutbounds: List<WorkspaceOutbound> = emptyList(),
    activeSelectedTargetId: String = "",
    isProbing: Boolean,
    onSelectNode: (OutboundMemberSnapshot) -> Unit,
    onSelectWorkspaceOutbound: (String) -> Unit = {},
    onQuickPasteImport: (String) -> Unit = {},
    onProbeGroup: () -> Unit,
    onOpenProxies: () -> Unit,
    maxVisibleNodes: Int = 6,
    modifier: Modifier = Modifier,
) {
    val scheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val largeFont = LocalDensity.current.fontScale >= 1.5f

    val actionsRow: @Composable () -> Unit = {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
            itemVerticalAlignment = Alignment.CenterVertically,
        ) {
            QuietHeaderTextAction(
                label = "导入",
                color = scheme.onSurfaceVariant,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    val clip = context.getSystemService(ClipboardManager::class.java)
                        ?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                    onQuickPasteImport(clip)
                },
            )
            if (running && groupTag.isNotEmpty()) {
                QuietHeaderTextAction(
                    label = if (isProbing) "测速中" else "测速",
                    color = scheme.onSurfaceVariant,
                    loading = isProbing,
                    enabled = !isProbing,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onProbeGroup()
                    },
                )
            }
            QuietHeaderTextAction(
                label = "全部",
                color = scheme.primary,
                onClick = onOpenProxies,
            )
        }
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (largeFont) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = "节点",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                )
                actionsRow()
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "节点",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    softWrap = false,
                )
                actionsRow()
            }
        }

        if (running && nodes.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                nodes.take(maxVisibleNodes).forEach { node ->
                    OverviewNodeRow(
                        name = node.label,
                        latencyMs = node.latencyMs,
                        state = node.state,
                        active = node.selected,
                        onClick = {
                            if (!node.selected) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSelectNode(node)
                            }
                        },
                    )
                }
            }
        } else if (workspaceOutbounds.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                workspaceOutbounds.take(maxVisibleNodes).forEach { ob ->
                    val active = ob.id == activeSelectedTargetId
                    OverviewNodeRow(
                        name = ob.displayName,
                        trailingBadge = shortOutboundBadge(ob),
                        latencyMs = -1L,
                        state = "unknown",
                        active = active,
                        onClick = {
                            if (!active) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSelectWorkspaceOutbound(ob.id)
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun QuietHeaderTextAction(
    label: String,
    color: Color,
    loading: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(12.dp),
                strokeWidth = 1.8.dp,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = color,
            maxLines = 1,
            softWrap = false,
        )
    }
}

@Composable
private fun OverviewNodeRow(
    name: String,
    latencyMs: Long,
    state: String,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    trailingBadge: String = "",
) {
    val ext = NexusTheme.colors
    val interaction = remember { MutableInteractionSource() }
    val reducedMotion = isReducedMotionEnabled()
    val activeSurface = if (ext.isDark) ext.wellSurface else ext.cardSurface
    val rowBg = animateColorAsState(
        targetValue = if (active) activeSurface else Color.Transparent,
        animationSpec = tween(if (reducedMotion) 0 else 140, easing = NexusStrongEaseOut),
        label = "overviewNodeBg",
    ).value

    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(10.dp),
        color = rowBg,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .tactilePress(interaction, pressedScale = 0.985f),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    if (active) {
                        val barW = 3.dp.toPx()
                        val insetY = 10.dp.toPx().coerceAtMost(size.height * 0.25f)
                        drawRoundRect(
                            color = ext.success,
                            topLeft = Offset(3.dp.toPx(), insetY),
                            size = Size(barW, (size.height - insetY * 2f).coerceAtLeast(barW)),
                            cornerRadius = CornerRadius(barW / 2f, barW / 2f),
                        )
                    }
                }
                .padding(start = 14.dp, end = 12.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(if (active) ext.success else ext.muted.copy(alpha = 0.42f), CircleShape),
            )
            Text(
                text = name,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (latencyMs >= 0L || isLatencyFailed(latencyMs, state)) {
                LatencyReadoutText(latencyMs = latencyMs, state = state)
            } else if (trailingBadge.isNotBlank()) {
                Text(
                    text = trailingBadge,
                    style = NexusNumericStyles.monoBadge,
                    fontWeight = FontWeight.Medium,
                    color = ext.muted,
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }
}
