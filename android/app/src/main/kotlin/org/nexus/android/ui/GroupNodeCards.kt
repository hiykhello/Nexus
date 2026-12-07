package org.nexus.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.ui.theme.NexusTheme

@Composable
internal fun GroupSummaryStrip(
    group: OutboundGroupSnapshot,
    isProbing: Boolean,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val stats = remember(group) { computeGroupLatencyStats(group.members) }
    val activeMember = group.members.firstOrNull { it.selected }
    val modeLabel = when {
        group.manualOverride -> "手动"
        group.mode == "selector" -> "手动"
        else -> "自动"
    }
    val (modeBg, modeFg) = when {
        group.manualOverride -> ext.warningContainer to ext.warning
        group.mode == "selector" -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
        else -> ext.wellSurface to MaterialTheme.colorScheme.onSurfaceVariant
    }

    OpticalCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        Text(
                            text = formatCanonicalGroupLabel(group.tag, group.displayName),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.ExtraBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        StatusPill(
                            text = modeLabel,
                            containerColor = modeBg,
                            contentColor = modeFg,
                        )
                    }
                    Text(
                        text = if (isProbing) "测速中…" else group.activeLabel.ifEmpty { "-" },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (stats.p50Ms != null) {
                            StatusPill(
                                text = "P50 ${stats.p50Ms}ms",
                                containerColor = ext.wellSurface,
                                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                mono = true,
                            )
                        }
                        if (activeMember != null && activeMember.latencyMs > 0L) {
                            LatencyReadoutText(latencyMs = activeMember.latencyMs, state = activeMember.state)
                        }
                    }
                    StatusPill(
                        text = "${stats.healthyCount}/${stats.total}",
                        containerColor = if (stats.healthyCount > 0) ext.successContainer else ext.mutedContainer,
                        contentColor = if (stats.healthyCount > 0) ext.success else ext.muted,
                        mono = true,
                    )
                }
            }
            if (isProbing) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(3.dp),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = ext.wellSurface,
                )
            } else {
                LatencySpectrumBar(
                    stats = stats,
                    height = 3.dp,
                )
            }
        }
    }
}

@Composable
internal fun GroupRailCard(
    group: OutboundGroupSnapshot,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val stats = remember(group) { computeGroupLatencyStats(group.members) }
    OpticalCard(
        cornerRadius = 12.dp,
        borderColor = if (selected) MaterialTheme.colorScheme.primary else ext.hairline,
        borderWidth = if (selected) 1.5.dp else 1.dp,
        accentTint = if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.08f) else Color.Transparent,
        onClick = onClick,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    if (selected) {
                        val railInset = 8.dp.toPx().coerceAtMost(size.height * 0.25f)
                        val railW = 3.dp.toPx()
                        drawRoundRect(
                            color = ext.success,
                            topLeft = Offset(2.dp.toPx(), railInset),
                            size = Size(railW, (size.height - railInset * 2f).coerceAtLeast(railW)),
                            cornerRadius = CornerRadius(railW / 2f, railW / 2f),
                        )
                    }
                }
                .padding(start = 13.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = formatCanonicalGroupLabel(group.tag, group.displayName),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (!group.manualOverride && group.mode != "selector") {
                    StatusPill(
                        text = "自动",
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                } else if (group.manualOverride) {
                    StatusPill(
                        text = "手动",
                        containerColor = ext.warningContainer,
                        contentColor = ext.warning,
                    )
                }
            }
            val p50Suffix = stats.p50Ms?.let { " · P50 ${it}ms" }.orEmpty()
            Text(
                text = "${group.activeLabel.ifEmpty { "-" }} · ${stats.healthyCount}/${stats.total}$p50Suffix",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            LatencySpectrumBar(stats = stats, height = 2.dp)
        }
    }
}

@Composable
internal fun GroupMemberCard(
    member: OutboundMemberSnapshot,
    onSelect: () -> Unit,
    isProbing: Boolean = false,
    groupMaxHealthyMs: Long = 0L,
    onProbe: (() -> Unit)? = null,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val selected = member.selected
    val meterFraction = computeMemberRelativeFraction(member.latencyMs, member.state, groupMaxHealthyMs)
    val meterColor = if (meterFraction <= 0f) {
        Color.Transparent
    } else {
        latencyTierContentColor(classifyLatencyTier(member.latencyMs, member.state), ext)
    }
    val meterAlpha = if (ext.isDark) 0.08f else 0.06f

    OpticalCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
        borderColor = if (selected) primary.copy(alpha = 0.80f) else ext.hairline,
        borderWidth = if (selected) 1.5.dp else 1.dp,
        accentTint = if (selected) primary.copy(alpha = if (ext.isDark) 0.14f else 0.07f) else Color.Transparent,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    if (selected) {
                        val railInset = 8.dp.toPx().coerceAtMost(size.height * 0.25f)
                        val railW = 3.dp.toPx()
                        drawRoundRect(
                            color = ext.success,
                            topLeft = Offset(2.dp.toPx(), railInset),
                            size = Size(railW, (size.height - railInset * 2f).coerceAtLeast(railW)),
                            cornerRadius = CornerRadius(railW / 2f, railW / 2f),
                        )
                    } else if (meterFraction > 0f) {
                        drawRect(
                            color = meterColor.copy(alpha = meterAlpha),
                            topLeft = Offset.Zero,
                            size = Size(size.width * meterFraction, size.height),
                        )
                    }
                }
                .padding(end = if (onProbe != null) 4.dp else 0.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(enabled = !selected, onClick = onSelect)
                    .padding(start = 14.dp, end = if (onProbe != null) 6.dp else 13.dp, top = 11.dp, bottom = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier.size(20.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    if (selected) {
                        Icon(
                            painter = painterResource(R.drawable.ic_check),
                            contentDescription = "当前节点",
                            tint = ext.success,
                            modifier = Modifier.size(18.dp),
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .background(ext.muted.copy(alpha = 0.42f), CircleShape),
                        )
                    }
                }
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = member.label,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (member.overridden) {
                        StatusPill(
                            text = "手动",
                            containerColor = ext.ruleVermilionContainer,
                            contentColor = ext.ruleVermilion,
                        )
                    }
                }
                LatencyReadoutText(latencyMs = member.latencyMs, state = member.state)
            }
            if (onProbe != null) {
                IconButton(
                    onClick = onProbe,
                    enabled = !isProbing,
                ) {
                    if (isProbing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = primary,
                        )
                    } else {
                        Icon(
                            painter = painterResource(R.drawable.ic_speed),
                            contentDescription = "单节点测速",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
        }
    }
}
