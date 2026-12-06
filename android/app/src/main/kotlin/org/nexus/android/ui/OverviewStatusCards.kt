package org.nexus.android.ui

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.ipc.ComponentHealthSnapshot
import org.nexus.android.ui.theme.NexusTheme
import kotlin.math.roundToInt

internal fun sampleRuntimeMemoryText(): String {
    val rt = Runtime.getRuntime()
    val used = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)
    return formatTrafficBytes(used)
}

/**
 * Nexus 2-segment proportion bar:
 * 8dp full-pill rounded bar rendered directly in the Draw phase (`drawBehind`) with smooth
 * ease-out ratio updates (instant when system reduced-motion is enabled).
 */
@Composable
internal fun NexusProportionBar(
    firstBytes: Long,
    secondBytes: Long,
    firstColor: Color,
    secondColor: Color,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val a = firstBytes.coerceAtLeast(0L)
    val b = secondBytes.coerceAtLeast(0L)
    val total = a + b
    val firstPct = if (total > 0L) ((a * 100.0) / total).roundToInt() else 0
    val secondPct = if (total > 0L) (100 - firstPct) else 0
    val hasBoth = firstPct > 0 && secondPct > 0
    val targetFirst = when {
        total == 0L -> 0f
        firstPct <= 0 -> 0f
        secondPct <= 0 -> 1f
        else -> (firstPct / 100f).coerceIn(0.06f, 0.94f)
    }
    val trackColor = ext.insetSurface
    val reducedMotion = isReducedMotionEnabled()
    val animatedFirstState = animateFloatAsState(
        targetValue = targetFirst,
        animationSpec = tween(if (reducedMotion) 0 else 200, easing = NexusStrongEaseOut),
        label = "proportionFirst",
    )

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(8.dp)
            .clip(CircleShape)
            .drawBehind {
                drawRect(color = trackColor)
                if (total > 0L && size.width > 0f) {
                    val gapPx = if (hasBoth) 2.dp.toPx() else 0f
                    val usable = (size.width - gapPx).coerceAtLeast(0f)
                    val firstFrac = animatedFirstState.value.coerceIn(0f, 1f)
                    val firstW = usable * firstFrac
                    val secondW = usable * (1f - firstFrac)
                    if (firstW > 0.5f) {
                        drawRect(color = firstColor, topLeft = Offset.Zero, size = Size(firstW, size.height))
                    }
                    if (secondW > 0.5f) {
                        val startX = if (firstW > 0.5f) firstW + gapPx else 0f
                        drawRect(color = secondColor, topLeft = Offset(startX, 0f), size = Size(secondW, size.height))
                    }
                }
            },
    )
}

/**
 * Concise runtime health & restart-required notice card rendered on Overview only when Core
 * reports `restart_required` or any degraded component (`listeners`, `dns`, `tun`).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RuntimeHealthNoticeCard(
    health: RuntimeHealthUi,
    onRestartCore: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val isDegraded = health.hasDegradedComponents
    val accent = if (isDegraded) ext.danger else ext.warning
    val container = if (isDegraded) ext.dangerContainer else ext.warningContainer
    val title = when {
        isDegraded && health.restartRequired -> "运行异常 · 需重启"
        isDegraded -> "部分功能异常"
        else -> "配置已变更 · 需重启"
    }
    val reasonLine = buildString {
        if (health.restartRequired && health.restartReasons.isNotEmpty()) {
            append("涉及：")
            append(health.restartReasons.joinToString("、") { formatRestartReasonLabel(it) })
        }
        val degradedDetails = health.components.degradedSummaries()
        if (degradedDetails.isNotEmpty()) {
            if (isNotEmpty()) append(" · ")
            append(degradedDetails.joinToString(" · "))
        }
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = container,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (reasonLine.isNotEmpty()) {
                        Text(
                            text = reasonLine,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (health.restartRequired && onRestartCore != null) {
                    FilledTonalButton(
                        onClick = onRestartCore,
                        shape = RoundedCornerShape(8.dp),
                    ) {
                        Text("立即重启", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    }
                }
            }
            if (isDegraded) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    ComponentHealthChip("入站", health.components.listeners)
                    ComponentHealthChip("DNS", health.components.dns)
                    ComponentHealthChip("TUN", health.components.tun)
                }
            }
        }
    }
}

@Composable
private fun ComponentHealthChip(
    label: String,
    component: ComponentHealthSnapshot,
) {
    val ext = NexusTheme.colors
    val suffix = when {
        component.state.equals("disabled", ignoreCase = true) -> "关闭"
        component.healthy && component.count > 0 -> "${component.count} 个监听"
        component.healthy -> "正常"
        else -> when (component.state.trim().lowercase()) {
            "off", "stopped" -> "已停用"
            "starting", "restarting" -> "启动中"
            "unavailable", "missing" -> "不可用"
            "error", "failed" -> "失败"
            else -> "异常"
        }
    }
    StatusPill(
        text = "$label · $suffix",
        containerColor = if (component.healthy) ext.cardSurface else ext.danger.copy(alpha = 0.18f),
        contentColor = if (component.healthy) MaterialTheme.colorScheme.onSurfaceVariant else ext.danger,
        mono = true,
    )
}
