package org.nexus.android.ui

import android.content.ClipboardManager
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
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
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
import org.nexus.android.bridge.workspace.SubscriptionItem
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

@Composable
internal fun QuickNodesCarouselCard(
    running: Boolean,
    groupTag: String,
    groupDisplayName: String = "",
    nodes: List<OutboundMemberSnapshot>,
    workspaceOutbounds: List<WorkspaceOutbound> = emptyList(),
    subscriptions: List<SubscriptionItem> = emptyList(),
    activeSelectedTargetId: String = "",
    isProbing: Boolean,
    onSelectNode: (OutboundMemberSnapshot) -> Unit,
    onSelectWorkspaceOutbound: (String) -> Unit = {},
    onQuickPasteImport: (String) -> Unit = {},
    onProbeGroup: () -> Unit,
    onOpenProxies: () -> Unit,
    maxVisibleNodes: Int = 6,
    nodeColumns: Int = 2,
    showP50Badge: Boolean = true,
    compactHeader: Boolean = !showP50Badge,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val knownSubIds = remember(subscriptions) { subscriptions.map { it.id }.toSet() }
    var selectedSubTab by rememberSaveable { mutableStateOf("all") }
    val effSubTab = if (selectedSubTab == "all" || selectedSubTab == "manual" || selectedSubTab in knownSubIds) selectedSubTab else "all"
    val subCounts = remember(workspaceOutbounds) {
        workspaceOutbounds.groupingBy { it.subscriptionId }.eachCount()
    }
    val manualCount = remember(workspaceOutbounds, knownSubIds) {
        workspaceOutbounds.count { it.subscriptionId.isBlank() || it.subscriptionId !in knownSubIds }
    }
    val filteredOutbounds = remember(workspaceOutbounds, effSubTab, knownSubIds) {
        filterAndSortOutbounds(workspaceOutbounds, effSubTab, knownSubIds, "", "default")
    }
    val filteredNodes = remember(nodes, filteredOutbounds, effSubTab) {
        if (effSubTab == "all") {
            nodes
        } else if (filteredOutbounds.isEmpty()) {
            emptyList()
        } else {
            val allowedTags = filteredOutbounds.flatMap { listOf(it.tag, it.id, it.name) }.toSet()
            nodes.filter { it.name in allowedTags || it.label in allowedTags }
        }
    }
    val stats = remember(filteredNodes) { computeGroupLatencyStats(filteredNodes) }
    val groupBadge = groupDisplayName.ifBlank { groupTag }

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("快速选点", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onSurface, maxLines = 1, softWrap = false, modifier = Modifier.weight(1f))
                Surface(
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        val clip = context.getSystemService(ClipboardManager::class.java)
                            ?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                        onQuickPasteImport(clip)
                    },
                    modifier = Modifier.minimumInteractiveComponentSize(),
                    shape = RoundedCornerShape(8.dp),
                    color = ext.wellSurface,
                ) {
                    Row(modifier = Modifier.padding(horizontal = if (compactHeader) 7.dp else 9.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(painterResource(R.drawable.ic_paste), "导入", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(14.dp))
                        if (!compactHeader) Text("导入", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary, maxLines = 1, softWrap = false)
                    }
                }
                if (running && groupTag.isNotEmpty()) {
                    Surface(
                        onClick = { if (!isProbing) { haptic.performHapticFeedback(HapticFeedbackType.LongPress); onProbeGroup() } },
                        modifier = Modifier.minimumInteractiveComponentSize(),
                        shape = RoundedCornerShape(8.dp),
                        color = ext.wellSurface,
                    ) {
                        Row(modifier = Modifier.padding(horizontal = if (compactHeader) 7.dp else 9.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (isProbing) CircularProgressIndicator(Modifier.size(13.dp), strokeWidth = 1.8.dp, color = MaterialTheme.colorScheme.primary)
                            else Icon(painterResource(R.drawable.ic_speed), "测速", tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(14.dp))
                            if (!compactHeader) Text(if (isProbing) "测速中" else "测速", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, maxLines = 1, softWrap = false)
                        }
                    }
                }
                Row(
                    modifier = Modifier.minimumInteractiveComponentSize().clip(RoundedCornerShape(8.dp)).clickable(onClick = onOpenProxies).padding(horizontal = 4.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("全部", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary, maxLines = 1, softWrap = false)
                    Icon(painterResource(R.drawable.ic_chevron_right), null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(15.dp))
                }
            }

            if (subscriptions.isNotEmpty()) {
                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorChoiceChip("全部 (${workspaceOutbounds.size})", selected = effSubTab == "all") { selectedSubTab = "all" }
                    EditorChoiceChip("手动 ($manualCount)", selected = effSubTab == "manual") { selectedSubTab = "manual" }
                    subscriptions.forEach { sub ->
                        val cnt = subCounts[sub.id] ?: 0
                        EditorChoiceChip("${sub.displayName} ($cnt)", selected = effSubTab == sub.id) { selectedSubTab = sub.id }
                    }
                }
            }

            val cols = nodeColumns.coerceIn(1, 3)
            if (running && nodes.isNotEmpty()) {
                if (showP50Badge && stats.p50Ms != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        StatusPill(
                            text = "P50 ${stats.p50Ms} ms",
                            containerColor = ext.wellSurface,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            mono = true,
                        )
                        StatusPill(
                            text = "${stats.healthyCount}/${stats.total} 可用",
                            containerColor = if (stats.healthyCount > 0) ext.successContainer else ext.mutedContainer,
                            contentColor = if (stats.healthyCount > 0) ext.success else ext.muted,
                            mono = true,
                        )
                    }
                }
                LatencySpectrumBar(stats = stats, height = 3.dp)
                if (filteredNodes.isEmpty()) {
                    Text("暂无节点", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        filteredNodes.take(maxVisibleNodes).chunked(cols).forEach { rowItems ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                rowItems.forEach { node ->
                                    BentoQuickNodeTile(
                                        name = node.label,
                                        badge = groupBadge,
                                        subtitle = if (node.overridden) "手动" else if (node.selected) "活动" else "",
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
                                repeat(cols - rowItems.size) { Spacer(Modifier.weight(1f)) }
                            }
                        }
                    }
                }
            } else if (filteredOutbounds.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    filteredOutbounds.take(maxVisibleNodes).chunked(cols).forEach { rowItems ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            rowItems.forEach { ob ->
                                val active = ob.id == activeSelectedTargetId
                                BentoQuickNodeTile(
                                    name = ob.displayName,
                                    badge = shortOutboundBadge(ob),
                                    subtitle = shortOutboundEndpoint(ob),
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
                            repeat(cols - rowItems.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
            } else if (workspaceOutbounds.isNotEmpty()) {
                Text("暂无节点", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun BentoQuickNodeTile(
    name: String,
    badge: String,
    subtitle: String,
    latencyMs: Long,
    state: String,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val interaction = remember { MutableInteractionSource() }
    val reducedMotion = isReducedMotionEnabled()
    val tileBg = animateColorAsState(
        targetValue = if (active) primary.copy(alpha = if (ext.isDark) 0.18f else 0.08f) else ext.wellSurface,
        animationSpec = tween(if (reducedMotion) 0 else 150, easing = NexusStrongEaseOut),
        label = "nodeTileBg",
    ).value
    val borderCol = animateColorAsState(
        targetValue = if (active) primary.copy(alpha = 0.72f) else ext.hairline.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) 0 else 150, easing = NexusStrongEaseOut),
        label = "nodeTileBorder",
    ).value
    Surface(
        onClick = onClick,
        interactionSource = interaction,
        shape = RoundedCornerShape(8.dp),
        color = tileBg,
        border = if (active) BorderStroke(1.2.dp, borderCol) else null,
        modifier = modifier.heightIn(min = 58.dp).tactilePress(interaction, pressedScale = 0.97f),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.SpaceBetween) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.size(7.dp).background(if (active) ext.success else ext.muted.copy(alpha = 0.55f), CircleShape))
                Text(name, style = MaterialTheme.typography.labelLarge, fontWeight = if (active) FontWeight.Bold else FontWeight.SemiBold, color = if (active) primary else MaterialTheme.colorScheme.onSurface, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                if (latencyMs >= 0L || isLatencyFailed(latencyMs, state)) LatencyReadoutText(latencyMs = latencyMs, state = state)
            }
            if (badge.isNotBlank() || subtitle.isNotBlank()) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (badge.isNotBlank()) {
                        Text(badge, style = NexusNumericStyles.monoBadge, fontWeight = FontWeight.Bold, color = if (active) primary else ext.muted, maxLines = 1)
                    }
                    if (subtitle.isNotBlank()) {
                        Text(subtitle, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                    }
                }
            }
        }
    }
}
