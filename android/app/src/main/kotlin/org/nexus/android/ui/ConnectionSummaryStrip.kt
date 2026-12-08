package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Border-first Connections KPI Card (`16dp` outer card hosting `12dp` inner tonal stat tiles).
 */
@Composable
internal fun ConnectionsKpiStrip(
    activeCount: Int,
    tcpCount: Int,
    udpCount: Int,
    downloadRateBps: Long,
    uploadRateBps: Long,
    totalDownload: Long,
    totalUpload: Long,
    proxyPercent: Int,
    compact: Boolean,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val hasLiveRate = downloadRateBps >= 0L && uploadRateBps >= 0L
    val dlPrimary = if (hasLiveRate) formatTrafficRate(downloadRateBps) else formatTrafficBytes(totalDownload)
    val ulPrimary = if (hasLiveRate) formatTrafficRate(uploadRateBps) else formatTrafficBytes(totalUpload)
    val proxyLabel = if (activeCount > 0) "$proxyPercent%" else "--"

    OpticalCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 16.dp,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BentoKpiTile(
                label = "活跃连接",
                value = "$activeCount",
                sub = "TCP $tcpCount / UDP $udpCount",
                valueColor = MaterialTheme.colorScheme.onSurface,
                compact = compact,
                modifier = Modifier.weight(1.06f).fillMaxHeight(),
            )
            BentoKpiTile(
                label = "下载",
                value = dlPrimary,
                sub = formatTrafficBytes(totalDownload),
                valueColor = ext.telemetryDownload,
                compact = compact,
                modifier = Modifier.weight(0.97f).fillMaxHeight(),
            )
            BentoKpiTile(
                label = "上传",
                value = ulPrimary,
                sub = formatTrafficBytes(totalUpload),
                valueColor = ext.telemetryUpload,
                compact = compact,
                modifier = Modifier.weight(0.97f).fillMaxHeight(),
            )
            if (!compact) {
                BentoKpiTile(
                    label = "代理占比",
                    value = proxyLabel,
                    sub = if (activeCount > 0) "直连 ${100 - proxyPercent}%" else "空闲",
                    valueColor = ext.success,
                    compact = false,
                    modifier = Modifier.weight(0.95f).fillMaxHeight(),
                )
            }
        }
    }
}

@Composable
private fun BentoKpiTile(
    label: String,
    value: String,
    sub: String,
    valueColor: Color,
    compact: Boolean,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = ext.wellSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = if (compact) 9.dp else 11.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(
                    fontFamily = FontFamily.SansSerif,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = if (compact) 15.sp else 18.sp,
                    fontFeatureSettings = "tnum",
                ),
                color = valueColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = sub,
                style = NexusNumericStyles.monoBadge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/**
 * Border-first Connection Card (`12dp` radius, `0.75dp` hairline, soft tonal pills).
 */
@Composable
internal fun ConnectionItemCard(
    conn: ActiveConnectionSnapshot,
    selected: Boolean,
    maxTotalBytes: Long = 0L,
    onInspect: () -> Unit,
    onClose: () -> Unit,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val targetHost = conn.target.ifEmpty {
        if (conn.destinationPort > 0) "${conn.path}:${conn.destinationPort}" else conn.path
    }
    val ruleBadge = conn.routeRule.substringBefore("->").trim().take(20)
    val isDirect = conn.outbound.equals("direct", ignoreCase = true)
    val connTotal = (conn.downloadBytes + conn.uploadBytes).coerceAtLeast(0L)
    val shareFrac = if (maxTotalBytes > 0L && connTotal > 0L) {
        (connTotal.toFloat() / maxTotalBytes.toFloat()).coerceIn(0.06f, 1f)
    } else 0f
    val rxFrac = if (connTotal > 0L) (conn.downloadBytes.toFloat() / connTotal.toFloat()).coerceIn(0f, 1f) else 0f

    OpticalCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
        borderColor = if (selected) primary else ext.hairline,
        borderWidth = if (selected) 1.5.dp else 0.75.dp,
        accentTint = if (selected) primary.copy(alpha = if (ext.isDark) 0.16f else 0.09f) else Color.Transparent,
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(end = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 58.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .clickable(onClick = onInspect)
                        .padding(start = 14.dp, end = 6.dp, top = 11.dp, bottom = if (shareFrac > 0f) 6.dp else 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    StatusPill(
                        text = formatProtocolLabel(conn.protocol),
                        containerColor = protocolContainerColor(conn.protocol),
                        contentColor = protocolContentColor(conn.protocol),
                        mono = true,
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = targetHost,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold,
                                color = if (selected) primary else MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                            if (ruleBadge.isNotEmpty()) {
                                StatusPill(
                                    text = ruleBadge,
                                    containerColor = if (isDirect) ext.successContainer else ext.wellSurface,
                                    contentColor = if (isDirect) ext.success else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = conn.outboundLabel.ifEmpty { conn.path },
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.SemiBold,
                                color = if (isDirect) ext.success else primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false),
                            )
                            Text(
                                text = "↓ ${formatTrafficBytes(conn.downloadBytes)}",
                                style = NexusNumericStyles.monoBadge,
                                color = ext.telemetryDownload,
                            )
                            Text(
                                text = "↑ ${formatTrafficBytes(conn.uploadBytes)}",
                                style = NexusNumericStyles.monoBadge,
                                color = ext.telemetryUpload,
                            )
                        }
                    }
                }
                IconButton(onClick = onClose) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .background(ext.wellSurface, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_close),
                            contentDescription = "断开连接",
                            tint = ext.danger,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                }
            }
            if (shareFrac > 0f) {
                val trackColor = ext.insetSurface
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, end = 14.dp, bottom = 10.dp)
                        .height(3.dp)
                        .clip(CircleShape)
                        .drawBehind {
                            drawRect(color = trackColor)
                            val barW = size.width * shareFrac
                            val rxW = barW * rxFrac
                            val txW = (barW - rxW).coerceAtLeast(0f)
                            if (rxW > 0.5f) drawRect(ext.telemetryDownload, Offset.Zero, Size(rxW, size.height))
                            if (txW > 0.5f) drawRect(ext.telemetryUpload, Offset(rxW, 0f), Size(txW, size.height))
                        },
                )
            }
        }
    }
}
