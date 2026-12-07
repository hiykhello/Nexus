package org.nexus.android.ui

import androidx.annotation.DrawableRes
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Clean flat Material 3 tonal card container with a crisp 1dp hairline border and optional subtle
 * state tint composited onto `surfaceContainerLow` (zero gradients or synthetic specular bars).
 */
@Composable
fun OpticalCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 12.dp,
    borderColor: Color = NexusTheme.colors.hairline,
    borderWidth: Dp = 1.dp,
    accentTint: Color = Color.Transparent,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val ext = NexusTheme.colors
    val shape = RoundedCornerShape(cornerRadius)
    val containerColor = if (accentTint != Color.Transparent) {
        accentTint.compositeOver(ext.cardSurface)
    } else {
        ext.cardSurface
    }
    val clickModifier = if (onClick != null) {
        Modifier.clip(shape).clickable(onClick = onClick)
    } else {
        Modifier
    }
    Surface(
        modifier = modifier.then(clickModifier),
        shape = shape,
        color = containerColor,
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = if (borderWidth > 0.dp && borderColor != Color.Transparent) {
            BorderStroke(borderWidth, borderColor)
        } else {
            null
        },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            content = content,
        )
    }
}

/**
 * Zero-subcomposition flat Material 3 segmented control:
 * - No `BoxWithConstraints`
 * - Sliding indicator animation read strictly inside Draw phase (`drawWithCache` -> `onDrawBehind`)
 * - Critically damped 140ms ease-out slide (instant when system reduced-motion is active)
 */
@Composable
fun OpticalSegmentedControl(
    options: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val reducedMotion = isReducedMotionEnabled()
    val count = options.size.coerceAtLeast(1)
    val selectedIdx = options.indexOfFirst { it.first == selectedKey }.coerceAtLeast(0)
    val pillShape = RoundedCornerShape(8.dp)
    val slotShape = RoundedCornerShape(6.dp)
    val primary = MaterialTheme.colorScheme.primary
    val activeFill = if (ext.isDark) MaterialTheme.colorScheme.primaryContainer else Color.White
    val activeInk = if (ext.isDark) MaterialTheme.colorScheme.onPrimaryContainer else primary
    val onSurfaceVariant = MaterialTheme.colorScheme.onSurfaceVariant

    val animatedIndexState = animateFloatAsState(
        targetValue = selectedIdx.toFloat(),
        animationSpec = tween(
            durationMillis = if (reducedMotion) 0 else 140,
            easing = FastOutSlowInEasing,
        ),
        label = "segIndex",
    )

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = pillShape,
        color = ext.wellSurface,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(3.dp)
                .drawWithCache {
                    val slotW = size.width / count.toFloat()
                    val h = size.height
                    val cr = CornerRadius(6.dp.toPx(), 6.dp.toPx())
                    val strokePx = 1.dp.toPx()
                    val halfStroke = strokePx * 0.5f
                    val innerCr = CornerRadius((6.dp.toPx() - halfStroke).coerceAtLeast(0f))
                    val rimStroke = Stroke(width = strokePx)
                    val rimColor = primary.copy(alpha = if (ext.isDark) 0.42f else 0.24f)
                    onDrawBehind {
                        val idx = animatedIndexState.value.coerceIn(0f, (count - 1).toFloat())
                        val left = slotW * idx
                        drawRoundRect(
                            color = activeFill,
                            topLeft = Offset(left, 0f),
                            size = Size(slotW, h),
                            cornerRadius = cr,
                        )
                        drawRoundRect(
                            color = rimColor,
                            topLeft = Offset(left + halfStroke, halfStroke),
                            size = Size((slotW - strokePx).coerceAtLeast(0f), (h - strokePx).coerceAtLeast(0f)),
                            cornerRadius = innerCr,
                            style = rimStroke,
                        )
                    }
                },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            options.forEach { (key, label) ->
                val selected = key == selectedKey
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .clip(slotShape)
                        .clickable(enabled = enabled && !selected) {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSelect(key)
                        }
                        .padding(horizontal = 6.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) activeInk else onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

/**
 * Edge-to-edge translucent top protection gradient ensuring status bar icons remain legible
 * while scrollable lists glide beneath the system status bar.
 */
@Composable
fun StatusBarProtection(
    color: Color = MaterialTheme.colorScheme.surface,
    modifier: Modifier = Modifier,
) {
    val density = LocalDensity.current
    val topPx = WindowInsets.statusBars.getTop(density)
    if (topPx <= 0) return
    val heightDp = with(density) { (topPx * 1.18f).toDp() }
    Spacer(
        modifier = modifier
            .fillMaxWidth()
            .height(heightDp)
            .background(
                Brush.verticalGradient(
                    colors = listOf(color, color.copy(alpha = 0.80f), Color.Transparent),
                ),
            ),
    )
}

@Composable
fun StatusPill(
    text: String,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier,
    mono: Boolean = false,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = containerColor,
    ) {
        Text(
            text = text,
            color = contentColor,
            style = if (mono) NexusNumericStyles.monoBadge else MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
    }
}

/**
 * Unified 5-tier semantic latency pill + unprobed state:
 * - Unprobed: Neutral "未测速"
 * - Failed (timeout/error/unreachable/circuit_open/0ms): Danger "超时"
 * - <80ms: Emerald
 * - 80..179ms: Cobalt
 * - 180..349ms: Amber
 * - >=350ms: Slow Orange
 */
@Composable
fun LatencyBadge(
    latencyMs: Long,
    state: String,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val tier = classifyLatencyTier(latencyMs, state)
    val bg = latencyTierContainerColor(tier, ext)
    val fg = latencyTierContentColor(tier, ext)
    val label = when (tier) {
        LatencyTier.UNPROBED -> "未测速"
        LatencyTier.FAILED -> "超时"
        else -> "$latencyMs ms"
    }
    StatusPill(
        text = label,
        containerColor = bg,
        contentColor = fg,
        mono = tier != LatencyTier.UNPROBED && tier != LatencyTier.FAILED,
        modifier = modifier,
    )
}

/**
 * 4-bar ascending optical signal strength indicator aligned with unified 5-tier latency colors.
 */
@Composable
fun SignalBarsIndicator(
    latencyMs: Long,
    state: String,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val tier = classifyLatencyTier(latencyMs, state)
    val activeBars = when (tier) {
        LatencyTier.FAST -> 4
        LatencyTier.GOOD -> 3
        LatencyTier.MEDIUM -> 2
        LatencyTier.SLOW -> 1
        LatencyTier.FAILED, LatencyTier.UNPROBED -> 0
    }
    val activeColor = latencyTierContentColor(tier, ext)
    val inactiveColor = if (tier == LatencyTier.FAILED) {
        ext.danger.copy(alpha = 0.24f)
    } else {
        ext.muted.copy(alpha = 0.28f)
    }
    Row(
        modifier = modifier,
        horizontalArrangement = Arrangement.spacedBy(2.dp),
        verticalAlignment = Alignment.Bottom,
    ) {
        SignalBarSlice(height = 4.dp, color = if (activeBars >= 1) activeColor else inactiveColor)
        SignalBarSlice(height = 7.dp, color = if (activeBars >= 2) activeColor else inactiveColor)
        SignalBarSlice(height = 10.dp, color = if (activeBars >= 3) activeColor else inactiveColor)
        SignalBarSlice(height = 13.dp, color = if (activeBars >= 4) activeColor else inactiveColor)
    }
}

@Composable
private fun SignalBarSlice(height: Dp, color: Color) {
    Box(
        modifier = Modifier
            .width(3.dp)
            .height(height)
            .background(color = color, shape = RoundedCornerShape(1.5.dp)),
    )
}

@Composable
fun EmptyStateCard(
    title: String,
    subtitle: String = "",
    @DrawableRes iconRes: Int,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    OpticalCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 26.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.size(22.dp),
                )
            }
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (subtitle.isNotBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (actionLabel != null && onAction != null) {
                Spacer(Modifier.height(4.dp))
                FilledTonalButton(onClick = onAction) {
                    Text(actionLabel)
                }
            }
        }
    }
}
