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
        color = ext.cardSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = pillPad,
                    modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp),
                ) { Text("设为直连", maxLines = 1) }
                FilledTonalButton(
                    onClick = { onCreateRule("route", "proxy") },
                    shape = RoundedCornerShape(10.dp),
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
                        shape = RoundedCornerShape(10.dp),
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
        shape = RoundedCornerShape(9.dp),
        color = if (emphasize) scheme.primary else ext.wellSurface,
        border = when {
            highlighted -> BorderStroke(1.5.dp, scheme.primary)
            !emphasize -> BorderStroke(0.75.dp, ext.hairline)
            else -> null
        },
        modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 40.dp),
    ) {
        Box(Modifier.padding(horizontal = 14.dp, vertical = 9.dp), contentAlignment = Alignment.Center) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (emphasize) FontWeight.Bold else FontWeight.Medium,
                color = if (emphasize) scheme.onPrimary else scheme.onSurface,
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
    showGroupPill: Boolean = true,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val sel = match.member.selected
    val bg = when {
        sel -> scheme.primary.copy(alpha = if (ext.isDark) 0.18f else 0.11f)
        highlighted -> scheme.primary.copy(alpha = if (ext.isDark) 0.14f else 0.08f)
        else -> ext.cardSurface
    }
    val borderColor = when {
        highlighted -> scheme.primary
        sel -> scheme.primary
        else -> ext.hairline
    }
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = bg,
        border = BorderStroke(if (highlighted || sel) 1.5.dp else 0.75.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp)
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(Modifier.size(8.dp).background(if (sel) scheme.primary else ext.muted.copy(alpha = 0.45f), CircleShape))
            Text(
                text = match.member.label,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = if (sel || highlighted) FontWeight.Bold else FontWeight.SemiBold,
                color = if (sel) scheme.primary else scheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (showGroupPill) {
                StatusPill(match.groupLabel, ext.wellSurface, scheme.onSurfaceVariant)
            }
            LatencyReadoutText(match.member.latencyMs, match.member.state)
        }
    }
}
