package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * FlClash-style `NetworkSpeedCard`:
 * - Rounded `28dp` Bento container with header (`实时速率` + clickable `18 连接` tonal pill)
 * - Two side-by-side `20dp` inner tonal speed tiles (`↓ 下载` & `↑ 上传`), each carrying its own
 *   independently scaled full-bleed smooth bottom area waveform (stacked cleanly at >= 1.5x font scale)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ThroughputSparklineCard(
    running: Boolean,
    downloadRateBps: Long,
    uploadRateBps: Long,
    downloadSamples: List<Long>,
    uploadSamples: List<Long>,
    downloadTotalBytes: Long = 0L,
    uploadTotalBytes: Long = 0L,
    activeSessions: Long = 0L,
    onsetMarkers: List<SparklineOnset> = emptyList(),
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val fontScale = LocalDensity.current.fontScale
    val largeFont = fontScale >= 1.5f

    val activeRx = if (running) downloadSamples else emptyList()
    val activeTx = if (running) uploadSamples else emptyList()
    val rxScaleBps = remember(activeRx) { computeSharedPeakScaleBps(activeRx, emptyList()) }
    val txScaleBps = remember(activeTx) { computeSharedPeakScaleBps(activeTx, emptyList()) }

    val a11ySummary = if (running) {
        "下载 ${formatTrafficRate(downloadRateBps)}，上传 ${formatTrafficRate(uploadRateBps)}"
    } else {
        "速率待机"
    }
    val sessionsActionText = if (running && activeSessions > 0L) "$activeSessions 连接" else null

    Surface(
        shape = RoundedCornerShape(28.dp),
        color = ext.cardSurface,
        border = BorderStroke(0.5.dp, ext.hairline),
        modifier = modifier
            .fillMaxWidth()
            .semantics { contentDescription = a11ySummary },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val sessionsPill: @Composable () -> Unit = {
                if (sessionsActionText != null) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = ext.wellSurface,
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
                    ) {
                        Text(
                            text = sessionsActionText,
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = scheme.primary,
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }
            }

            if (largeFont) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    itemVerticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "实时速率",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 1,
                    )
                    sessionsPill()
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = "实时速率",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    sessionsPill()
                }
            }

            if (largeFont) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    FlSpeedTile(
                        arrow = "↓",
                        label = "下载",
                        rateBps = if (running) downloadRateBps else 0L,
                        totalBytes = downloadTotalBytes,
                        samples = activeRx,
                        scaleBps = rxScaleBps,
                        accentColor = ext.telemetryDownload,
                        onClick = onClick,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    FlSpeedTile(
                        arrow = "↑",
                        label = "上传",
                        rateBps = if (running) uploadRateBps else 0L,
                        totalBytes = uploadTotalBytes,
                        samples = activeTx,
                        scaleBps = txScaleBps,
                        accentColor = ext.telemetryUpload,
                        onClick = onClick,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    FlSpeedTile(
                        arrow = "↓",
                        label = "下载",
                        rateBps = if (running) downloadRateBps else 0L,
                        totalBytes = downloadTotalBytes,
                        samples = activeRx,
                        scaleBps = rxScaleBps,
                        accentColor = ext.telemetryDownload,
                        onClick = onClick,
                        modifier = Modifier.weight(1f),
                    )
                    FlSpeedTile(
                        arrow = "↑",
                        label = "上传",
                        rateBps = if (running) uploadRateBps else 0L,
                        totalBytes = uploadTotalBytes,
                        samples = activeTx,
                        scaleBps = txScaleBps,
                        accentColor = ext.telemetryUpload,
                        onClick = onClick,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

@Composable
private fun FlSpeedTile(
    arrow: String,
    label: String,
    rateBps: Long,
    totalBytes: Long,
    samples: List<Long>,
    scaleBps: Float,
    accentColor: Color,
    onClick: (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val density = LocalDensity.current
    val (valueText, unitText) = remember(rateBps) { splitTrafficRate(rateBps) }
    val totalText = remember(totalBytes) { formatTrafficBytes(totalBytes) }
    val linePath = remember { Path() }
    val areaPath = remember { Path() }
    val scratch = remember { WaveScratchBuffers() }
    val strokePx = remember(density) { with(density) { 2.dp.toPx() } }
    val lineStroke = remember(strokePx) { Stroke(width = strokePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }
    val idleStrokePx = remember(density) { with(density) { 1.5.dp.toPx() } }

    val largeFont = density.fontScale >= 1.5f
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = ext.wellSurface,
        modifier = modifier
            .heightIn(min = if (largeFont) 168.dp else 118.dp)
            .clip(RoundedCornerShape(20.dp))
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
    ) {
        Box(modifier = Modifier.fillMaxWidth().heightIn(min = if (largeFont) 168.dp else 118.dp).clipToBounds()) {
            Box(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .height(if (largeFont) 46.dp else 54.dp)
                    .drawWithCache {
                        val baselineY = size.height
                        val padTop = 6.dp.toPx()
                        val fillColor = accentColor.copy(alpha = if (ext.isDark) 0.18f else 0.12f)
                        val hasWave = buildCalibratedWavePaths(
                            samples = samples,
                            topScale = scaleBps,
                            width = size.width,
                            leftOffset = 0f,
                            chartTop = padTop,
                            baselineY = baselineY,
                            strokeWidthPx = strokePx,
                            linePath = linePath,
                            areaPath = areaPath,
                            scratch = scratch,
                        )
                        onDrawBehind {
                            if (hasWave) {
                                drawPath(path = areaPath, color = fillColor)
                                drawPath(path = linePath, color = accentColor, style = lineStroke)
                            } else {
                                drawLine(
                                    color = accentColor.copy(alpha = 0.28f),
                                    start = Offset(0f, baselineY - 4.dp.toPx()),
                                    end = Offset(size.width, baselineY - 4.dp.toPx()),
                                    strokeWidth = idleStrokePx,
                                )
                            }
                        }
                    },
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 14.dp, end = 14.dp, top = 12.dp, bottom = if (largeFont) 50.dp else 12.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = arrow,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.ExtraBold,
                        color = accentColor,
                        maxLines = 1,
                    )
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = scheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row(
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = valueText,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold,
                        color = scheme.onSurface,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = unitText,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurfaceVariant,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier.padding(bottom = 2.dp),
                    )
                }
                Text(
                    text = totalText,
                    style = NexusNumericStyles.monoBadge,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
