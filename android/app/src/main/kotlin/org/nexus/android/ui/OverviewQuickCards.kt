package org.nexus.android.ui

import android.content.ClipboardManager
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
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
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val largeFont = LocalDensity.current.fontScale >= 1.5f

    val actionsRow: @Composable () -> Unit = {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
            itemVerticalAlignment = Alignment.CenterVertically,
        ) {
            TonalPillAction(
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
                TonalPillAction(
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
            TonalPillAction(
                label = "全部",
                color = scheme.primary,
                onClick = onOpenProxies,
            )
        }
    }

    Surface(
        shape = RoundedCornerShape(28.dp),
        color = ext.cardSurface,
        border = BorderStroke(0.5.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (largeFont) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "节点",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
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
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 1,
                        softWrap = false,
                    )
                    actionsRow()
                }
            }

            if (running && nodes.isNotEmpty()) {
                val visible = nodes.take(maxVisibleNodes)
                if (largeFont) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        visible.forEach { node ->
                            FlMobileProxyTile(
                                name = node.label,
                                subtitle = if (node.overridden) "手动" else "",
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
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        visible.chunked(2).forEach { pair ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                pair.forEach { node ->
                                    FlMobileProxyTile(
                                        name = node.label,
                                        subtitle = if (node.overridden) "手动" else "",
                                        latencyMs = node.latencyMs,
                                        state = node.state,
                                        active = node.selected,
                                        onClick = {
                                            if (!node.selected) {
                                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                                onSelectNode(node)
                                            }
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                if (pair.size == 1) Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            } else if (workspaceOutbounds.isNotEmpty()) {
                val visible = workspaceOutbounds.take(maxVisibleNodes)
                if (largeFont) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        visible.forEach { ob ->
                            val active = ob.id == activeSelectedTargetId
                            FlMobileProxyTile(
                                name = ob.displayName,
                                subtitle = shortOutboundBadge(ob),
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
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        visible.chunked(2).forEach { pair ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                pair.forEach { ob ->
                                    val active = ob.id == activeSelectedTargetId
                                    FlMobileProxyTile(
                                        name = ob.displayName,
                                        subtitle = shortOutboundBadge(ob),
                                        latencyMs = -1L,
                                        state = "unknown",
                                        active = active,
                                        onClick = {
                                            if (!active) {
                                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                                onSelectWorkspaceOutbound(ob.id)
                                            }
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                if (pair.size == 1) Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TonalPillAction(
    label: String,
    color: Color,
    loading: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = ext.wellSurface,
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(999.dp))
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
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
}

@Composable
private fun FlMobileProxyTile(
    name: String,
    subtitle: String,
    latencyMs: Long,
    state: String,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val reducedMotion = isReducedMotionEnabled()
    val targetBg = if (active) {
        scheme.primary.copy(alpha = if (ext.isDark) 0.16f else 0.10f).compositeOver(ext.cardSurface)
    } else {
        ext.wellSurface
    }
    val tileBg = animateColorAsState(
        targetValue = targetBg,
        animationSpec = tween(if (reducedMotion) 0 else 140, easing = NexusStrongEaseOut),
        label = "overviewNodeBg",
    ).value

    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(18.dp),
        color = tileBg,
        border = if (active) BorderStroke(1.5.dp, scheme.primary) else null,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 74.dp)
            .tactilePress(interaction, pressedScale = 0.98f),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = if (active) FontWeight.Bold else FontWeight.SemiBold,
                    color = if (active) scheme.primary else scheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (active) {
                    Box(
                        modifier = Modifier
                            .size(18.dp)
                            .background(scheme.primary, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_check),
                            contentDescription = "已选",
                            tint = scheme.onPrimary,
                            modifier = Modifier.size(11.dp),
                        )
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = ext.muted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                LatencyReadoutText(latencyMs = latencyMs, state = state)
            }
        }
    }
}
