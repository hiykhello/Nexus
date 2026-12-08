package org.nexus.android.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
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
