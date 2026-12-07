package org.nexus.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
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
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nexus.android.ui.theme.NexusTheme

/**
 * Minimalist borderless throughput telemetry section:
 * - Quiet section label + right-aligned plain text connection link (`18 连接`)
 * - Compact tabular RX/TX live rate + cumulative total readout
 * - Borderless subtle-surface waveform with a single 50% horizontal guide and thin 1dp amber switch lines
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
    val density = LocalDensity.current
    val fontScale = density.fontScale
    val largeFont = fontScale >= 1.5f
    val rxLinePath = remember { Path() }
    val rxAreaPath = remember { Path() }
    val txLinePath = remember { Path() }
    val scratch = remember { WaveScratchBuffers() }

    val activeRx = if (running) downloadSamples else emptyList()
    val activeTx = if (running) uploadSamples else emptyList()
    val activeOnsets = if (running) onsetMarkers else emptyList()
    val sharedScaleBps = remember(activeRx, activeTx) {
        computeSharedPeakScaleBps(activeRx, activeTx)
    }

    val a11ySummary = if (running) {
        "下载 ${formatTrafficRate(downloadRateBps)}，上传 ${formatTrafficRate(uploadRateBps)}"
    } else {
        "速率待机"
    }
    val sessionsActionText = if (running && activeSessions > 0L) "$activeSessions 连接" else null

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val sessionsButton: @Composable () -> Unit = {
            if (sessionsActionText != null) {
                Box(
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .clip(RoundedCornerShape(8.dp))
                        .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
                        .padding(horizontal = 6.dp, vertical = 6.dp),
                    contentAlignment = Alignment.CenterEnd,
                ) {
                    Text(
                        text = sessionsActionText,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = scheme.primary,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
        }

        if (largeFont) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "速率",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                )
                sessionsButton()
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "速率",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                sessionsButton()
            }
        }

        if (largeFont) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                QuietRateLine(
                    arrow = "↓",
                    rateBps = if (running) downloadRateBps else 0L,
                    totalBytes = downloadTotalBytes,
                    accentColor = ext.telemetryDownload,
                    modifier = Modifier.fillMaxWidth(),
                )
                QuietRateLine(
                    arrow = "↑",
                    rateBps = if (running) uploadRateBps else 0L,
                    totalBytes = uploadTotalBytes,
                    accentColor = ext.telemetryUpload,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                QuietRateLine(
                    arrow = "↓",
                    rateBps = if (running) downloadRateBps else 0L,
                    totalBytes = downloadTotalBytes,
                    accentColor = ext.telemetryDownload,
                    modifier = Modifier.weight(1f),
                )
                QuietRateLine(
                    arrow = "↑",
                    rateBps = if (running) uploadRateBps else 0L,
                    totalBytes = uploadTotalBytes,
                    accentColor = ext.telemetryUpload,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        val chartHeight = if (fontScale > 1.3f) 96.dp else 88.dp
        val rxStrokePx = remember(density) { with(density) { 2.dp.toPx() } }
        val rxStroke = remember(rxStrokePx) { Stroke(width = rxStrokePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }
        val txStrokePx = remember(density) { with(density) { 1.5.dp.toPx() } }
        val txStroke = remember(density, txStrokePx) {
            val txDash = PathEffect.dashPathEffect(with(density) { floatArrayOf(5.dp.toPx(), 4.dp.toPx()) }, 0f)
            Stroke(width = txStrokePx, cap = StrokeCap.Round, join = StrokeJoin.Round, pathEffect = txDash)
        }
        val onsetDash = remember(density) {
            PathEffect.dashPathEffect(with(density) { floatArrayOf(3.dp.toPx(), 3.dp.toPx()) }, 0f)
        }
        val idleStrokePx = remember(density) { with(density) { 1.5.dp.toPx() } }
        val onsetStrokePx = remember(density) { with(density) { 1.dp.toPx() } }

        Surface(
            shape = RoundedCornerShape(10.dp),
            color = ext.wellSurface.copy(alpha = if (ext.isDark) 0.72f else 0.85f),
            modifier = Modifier
                .fillMaxWidth()
                .height(chartHeight)
                .clip(RoundedCornerShape(10.dp))
                .semantics { contentDescription = a11ySummary }
                .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clipToBounds()
                    .drawWithCache {
                        val padTop = 10.dp.toPx()
                        val padBottom = 4.dp.toPx()
                        val baselineY = size.height - padBottom
                        val midY = padTop + (baselineY - padTop) * 0.50f

                        val rxFillColor = ext.telemetryDownload.copy(alpha = if (ext.isDark) 0.16f else 0.10f)
                        val guideColor = ext.hairline.copy(alpha = 0.70f)
                        val amber = ext.warning
                        val sampleCount = maxOf(activeRx.size, activeTx.size, 12)

                        val hasRx = buildCalibratedWavePaths(
                            samples = activeRx,
                            topScale = sharedScaleBps,
                            width = size.width,
                            leftOffset = 0f,
                            chartTop = padTop,
                            baselineY = baselineY,
                            strokeWidthPx = rxStrokePx,
                            linePath = rxLinePath,
                            areaPath = rxAreaPath,
                            scratch = scratch,
                        )
                        val hasTx = buildCalibratedWavePaths(
                            samples = activeTx,
                            topScale = sharedScaleBps,
                            width = size.width,
                            leftOffset = 0f,
                            chartTop = padTop,
                            baselineY = baselineY,
                            strokeWidthPx = txStrokePx,
                            linePath = txLinePath,
                            areaPath = null,
                            scratch = scratch,
                        )
                        val onsetCount = activeOnsets.size
                        scratch.ensureOnsetCapacity(onsetCount)
                        for (i in 0 until onsetCount) {
                            scratch.onsetXs[i] = onsetSampleX(activeOnsets[i].sampleIndex, sampleCount, size.width, 0f)
                        }

                        onDrawBehind {
                            drawLine(guideColor, Offset(0f, midY), Offset(size.width, midY), 1f)

                            if (hasRx) {
                                drawPath(path = rxAreaPath, color = rxFillColor)
                                drawPath(path = rxLinePath, color = ext.telemetryDownload, style = rxStroke)
                            } else {
                                drawLine(
                                    color = ext.telemetryDownload.copy(alpha = 0.40f),
                                    start = Offset(0f, baselineY),
                                    end = Offset(size.width, baselineY),
                                    strokeWidth = idleStrokePx,
                                )
                            }
                            if (hasTx) {
                                drawPath(path = txLinePath, color = ext.telemetryUpload, style = txStroke)
                            }
                            for (i in 0 until onsetCount) {
                                val x = scratch.onsetXs[i]
                                drawLine(
                                    color = amber,
                                    start = Offset(x, 0f),
                                    end = Offset(x, baselineY),
                                    strokeWidth = onsetStrokePx,
                                    pathEffect = onsetDash,
                                )
                            }
                        }
                    },
            )
        }
    }
}

@Composable
private fun QuietRateLine(
    arrow: String,
    rateBps: Long,
    totalBytes: Long,
    accentColor: Color,
    modifier: Modifier = Modifier,
) {
    val mutedColor = MaterialTheme.colorScheme.onSurfaceVariant
    val rateText = remember(rateBps) { formatTrafficRate(rateBps) }
    val totalText = remember(totalBytes) { formatTrafficBytes(totalBytes) }
    val text = remember(arrow, rateText, totalText, accentColor, mutedColor) {
        buildAnnotatedString {
            withStyle(
                SpanStyle(
                    color = accentColor,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.5.sp,
                    fontFeatureSettings = "tnum",
                ),
            ) {
                append("$arrow $rateText")
            }
            withStyle(
                SpanStyle(
                    color = mutedColor,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    fontSize = 11.5.sp,
                    fontFeatureSettings = "tnum",
                ),
            ) {
                append("  $totalText")
            }
        }
    }
    Text(
        text = text,
        maxLines = 1,
        softWrap = false,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier,
    )
}
