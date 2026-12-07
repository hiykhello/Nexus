package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun DomainDiagnosticCard(
    host: String,
    running: Boolean,
    loading: Boolean,
    explain: RuleExplainSummary?,
    dns: DnsQueryResult?,
    onFlushFakeIp: () -> Unit,
    onCreateRule: (action: String, outbound: String) -> Unit,
) {
    val ext = NexusTheme.colors
    val hasFakeIp = dns?.answers?.any { isFakeIpAddress(it.data) } == true
    val pillPad = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ext.wellSurface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.40f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = host,
                    style = NexusNumericStyles.rateReadout,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (loading) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                else if (!running) StatusPill("未运行 · 仅本地匹配", ext.mutedContainer, ext.muted)
            }
            if (explain != null) {
                val safeOutbound = maskInternalTargetId(explain.outbound)
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(explain.routeRule, ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.align(Alignment.CenterVertically))
                    Text("→", style = MaterialTheme.typography.labelSmall, color = ext.muted, modifier = Modifier.align(Alignment.CenterVertically))
                    StatusPill(
                        text = "${explain.action} · $safeOutbound",
                        containerColor = if (explain.action == "拦截") ext.dangerContainer else MaterialTheme.colorScheme.primaryContainer,
                        contentColor = if (explain.action == "拦截") ext.danger else MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                    StatusPill(explain.dnsPolicy, ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant, mono = true, modifier = Modifier.align(Alignment.CenterVertically))
                }
            } else if (!loading && dns == null) {
                Text(
                    text = if (running) "暂无诊断结果" else "未运行",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (dns != null) {
                HorizontalDivider(color = ext.hairline)
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    val answerText = when {
                        !dns.ok -> dns.errorMessage.ifEmpty { "解析失败" }
                        dns.answers.isEmpty() -> "无记录 (${dns.rcodeName.ifEmpty { "NOERROR" }})"
                        else -> dns.answers.take(2).joinToString(", ") { it.data }
                    }
                    Text(
                        text = answerText,
                        style = NexusNumericStyles.monoBadge,
                        color = if (dns.ok) MaterialTheme.colorScheme.onSurface else ext.danger,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (hasFakeIp) StatusPill("FakeIP", ext.telemetryUploadContainer, ext.telemetryUpload, mono = true)
                    if (dns.elapsedMs > 0L) Text("${dns.elapsedMs} ms", style = NexusNumericStyles.monoBadge, color = ext.success)
                }
            }
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { onCreateRule("route", "direct") },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = pillPad,
                    modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp),
                ) { Text("设为直连", maxLines = 1) }
                FilledTonalButton(
                    onClick = { onCreateRule("route", "proxy") },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    ),
                    contentPadding = pillPad,
                    modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp),
                ) { Text("设为代理", maxLines = 1) }
                if (hasFakeIp && running) {
                    OutlinedButton(
                        onClick = onFlushFakeIp,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = pillPad,
                        modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp),
                    ) { Text("刷新 FakeIP", maxLines = 1) }
                }
            }
        }
    }
}

@Composable
internal fun CommandActionChip(
    label: String,
    selected: Boolean,
    highlighted: Boolean = false,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val emphasize = selected || highlighted
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (emphasize) scheme.primaryContainer else ext.wellSurface,
        border = BorderStroke(if (highlighted) 2.dp else 1.dp, if (emphasize) scheme.primary else ext.hairline),
        modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 40.dp),
    ) {
        Box(Modifier.padding(horizontal = 13.dp, vertical = 9.dp), contentAlignment = Alignment.Center) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (emphasize) FontWeight.Bold else FontWeight.Medium,
                color = if (emphasize) scheme.onPrimaryContainer else scheme.onSurface,
                maxLines = 1,
                softWrap = false,
            )
        }
    }
}

@Composable
internal fun QuickCommandNodeRow(
    match: QuickNodeMatch,
    highlighted: Boolean,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val sel = match.member.selected
    val bg = when {
        sel -> scheme.primaryContainer
        highlighted -> scheme.primary.copy(alpha = if (ext.isDark) 0.16f else 0.08f)
        else -> ext.wellSurface
    }
    val borderColor = when {
        highlighted -> scheme.primary
        sel -> scheme.primary.copy(alpha = 0.72f)
        else -> ext.hairline
    }
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = bg,
        border = BorderStroke(if (highlighted) 2.dp else 1.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .drawBehind {
                    if (sel) {
                        drawRect(
                            color = ext.success,
                            topLeft = Offset.Zero,
                            size = Size(3.dp.toPx(), size.height),
                        )
                    }
                }
                .padding(start = 13.dp, end = 12.dp, top = 9.dp, bottom = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(Modifier.size(7.dp).background(if (sel) ext.success else ext.muted.copy(alpha = 0.45f), CircleShape))
            Text(
                text = match.member.label,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = if (sel || highlighted) FontWeight.Bold else FontWeight.Medium,
                color = if (sel) scheme.onPrimaryContainer else scheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            StatusPill(match.groupLabel, ext.insetSurface, scheme.onSurfaceVariant)
            SignalBarsIndicator(match.member.latencyMs, match.member.state)
            LatencyBadge(match.member.latencyMs, match.member.state)
        }
    }
}
