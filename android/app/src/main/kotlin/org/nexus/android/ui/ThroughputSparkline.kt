package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
 * Unified Dual-Series Throughput & Waveform Card (`16dp` border-first card):
 * - Top Upload (`↑`, emerald badge) & Download (`↓`, blue badge) live rate counters
 * - Shared proportional dual-series smooth Bezier area & line chart with 3 whisper guide lines
 * - Zero heap allocations on the 1Hz draw path via preallocated `Path` & `WaveScratchBuffers`
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ThroughputSparklineCard(
    running: Boolean,
    downloadRateBps: Long,
    uploadRateBps: Long,
    downloadSamples: List<Long>,
    uploadSamples: List<Long>,
    onsetMarkers: List<SparklineOnset> = emptyList(),
    onClick: (() -> Unit)? = null,
    fillHeight: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val density = LocalDensity.current
    val largeFont = density.fontScale >= 1.5f

    val activeRx = if (running) downloadSamples else emptyList()
    val activeTx = if (running) uploadSamples else emptyList()
    val sharedScaleBps = remember(activeRx, activeTx) { computeSharedPeakScaleBps(activeRx, activeTx) }
    val rawPeakBps = remember(activeRx, activeTx) {
        maxOf(activeRx.maxOrNull() ?: 0L, activeTx.maxOrNull() ?: 0L)
    }

    val rxLinePath = remember { Path() }
    val rxAreaPath = remember { Path() }
    val txLinePath = remember { Path() }
    val txAreaPath = remember { Path() }
    val rxScratch = remember { WaveScratchBuffers() }
    val txScratch = remember { WaveScratchBuffers() }

    val rxStrokePx = remember(density) { with(density) { 2.dp.toPx() } }
    val txStrokePx = remember(density) { with(density) { 1.8.dp.toPx() } }
    val guideStrokePx = remember(density) { with(density) { 0.75.dp.toPx() } }
    val idleStrokePx = remember(density) { with(density) { 1.5.dp.toPx() } }
    val rxStroke = remember(rxStrokePx) { Stroke(width = rxStrokePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }
    val txStroke = remember(txStrokePx) { Stroke(width = txStrokePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }

    val uploadLabel = nxT("上传速率", "Upload")
    val downloadLabel = nxT("下载速率", "Download")
    val a11ySummary = if (running) {
        nxT(
            "上传 ${formatTrafficRate(uploadRateBps)}，下载 ${formatTrafficRate(downloadRateBps)}",
            "Upload ${formatTrafficRate(uploadRateBps)}, Download ${formatTrafficRate(downloadRateBps)}",
        )
    } else {
        nxT("速率待机", "Idle")
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ext.cardSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .semantics { contentDescription = a11ySummary },
    ) {
        Column(
            modifier = (if (fillHeight) Modifier.fillMaxSize() else Modifier.fillMaxWidth()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (largeFont) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    DualRateHeaderItem(
                        arrow = "↑",
                        label = uploadLabel,
                        rateBps = if (running) uploadRateBps else 0L,
                        tintFg = ext.telemetryUpload,
                        tintBg = ext.telemetryUploadContainer,
                    )
                    DualRateHeaderItem(
                        arrow = "↓",
                        label = downloadLabel,
                        rateBps = if (running) downloadRateBps else 0L,
                        tintFg = ext.telemetryDownload,
                        tintBg = ext.telemetryDownloadContainer,
                    )
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(20.dp),
                ) {
                    DualRateHeaderItem(
                        arrow = "↑",
                        label = uploadLabel,
                        rateBps = if (running) uploadRateBps else 0L,
                        tintFg = ext.telemetryUpload,
                        tintBg = ext.telemetryUploadContainer,
                    )
                    DualRateHeaderItem(
                        arrow = "↓",
                        label = downloadLabel,
                        rateBps = if (running) downloadRateBps else 0L,
                        tintFg = ext.telemetryDownload,
                        tintBg = ext.telemetryDownloadContainer,
                    )
                    Spacer(modifier = Modifier.weight(1f))
                    if (running && rawPeakBps > 0L) {
                        Text(
                            text = formatTrafficRate(rawPeakBps),
                            style = NexusNumericStyles.monoBadge,
                            color = ext.muted,
                            maxLines = 1,
                        )
                    }
                }
            }

            // Shared Dual-Series Area & Line Chart Canvas
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(
                        if (fillHeight) Modifier.heightIn(min = 144.dp).weight(1f)
                        else Modifier.height(144.dp),
                    )
                    .clipToBounds()
                    .drawWithCache {
                        val baselineY = size.height - 1f
                        val padTop = 6.dp.toPx()
                        val guideColor = ext.hairline
                        val rxFill = ext.telemetryDownload.copy(alpha = if (ext.isDark) 0.17f else 0.12f)
                        val txFill = ext.telemetryUpload.copy(alpha = if (ext.isDark) 0.15f else 0.11f)
                        val onsetColor = scheme.primary.copy(alpha = 0.42f)
                        val idleColor = ext.hairlineStrong.copy(alpha = 0.55f)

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
                            scratch = rxScratch,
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
                            areaPath = txAreaPath,
                            scratch = txScratch,
                        )

                        val sampleCount = maxOf(activeRx.size, activeTx.size)
                        val onsetCount = if (running && sampleCount >= 2) onsetMarkers.size else 0
                        if (onsetCount > 0) {
                            rxScratch.ensureOnsetCapacity(onsetCount)
                            for (i in 0 until onsetCount) {
                                rxScratch.onsetXs[i] = onsetSampleX(
                                    sampleIndex = onsetMarkers[i].sampleIndex,
                                    sampleCount = sampleCount,
                                    width = size.width,
                                    leftOffset = 0f,
                                )
                            }
                        }

                        onDrawBehind {
                            // 3 whisper horizontal guide lines + bottom baseline
                            drawLine(guideColor, Offset(0f, size.height * 0.25f), Offset(size.width, size.height * 0.25f), guideStrokePx)
                            drawLine(guideColor, Offset(0f, size.height * 0.50f), Offset(size.width, size.height * 0.50f), guideStrokePx)
                            drawLine(guideColor, Offset(0f, size.height * 0.75f), Offset(size.width, size.height * 0.75f), guideStrokePx)
                            drawLine(guideColor, Offset(0f, baselineY), Offset(size.width, baselineY), guideStrokePx)

                            if (hasRx) {
                                drawPath(rxAreaPath, color = rxFill)
                                drawPath(rxLinePath, color = ext.telemetryDownload, style = rxStroke)
                            }
                            if (hasTx) {
                                drawPath(txAreaPath, color = txFill)
                                drawPath(txLinePath, color = ext.telemetryUpload, style = txStroke)
                            }
                            if (!hasRx && !hasTx) {
                                val y = baselineY - 1.5f
                                drawLine(idleColor, Offset(0f, y), Offset(size.width, y), idleStrokePx, StrokeCap.Round)
                            }
                            for (i in 0 until onsetCount) {
                                val x = rxScratch.onsetXs[i]
                                drawLine(onsetColor, Offset(x, padTop), Offset(x, baselineY), guideStrokePx)
                            }
                        }
                    },
            )
        }
    }
}

@Composable
private fun DualRateHeaderItem(
    arrow: String,
    label: String,
    rateBps: Long,
    tintFg: Color,
    tintBg: Color,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val (valueText, unitText) = remember(rateBps) { splitTrafficRate(rateBps) }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(34.dp)
                .background(tintBg, RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = arrow,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = tintFg,
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = ext.muted,
                maxLines = 1,
            )
            Row(
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = valueText,
                    style = NexusNumericStyles.kpiCompact,
                    fontWeight = FontWeight.Bold,
                    color = scheme.onSurface,
                    maxLines = 1,
                    softWrap = false,
                )
                Text(
                    text = unitText,
                    style = NexusNumericStyles.monoBadge,
                    fontWeight = FontWeight.SemiBold,
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
