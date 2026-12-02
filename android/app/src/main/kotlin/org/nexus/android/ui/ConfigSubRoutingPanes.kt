package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

private val DOMAIN_STRATEGIES = listOf(
    "as-is" to "as-is",
    "ip-if-non-match" to "ip-if-non-match",
    "ip-on-demand" to "ip-on-demand",
)

/**
 * Routing -> Schemes (`方案`) pane:
 * Switch, create, duplicate, delete `RoutingSchemeItem`, set arbitrary `defaultTarget` & `domainStrategy`.
 * Orthogonal to `Rule | Global | Direct` mode (switching resets Mode -> `rule`).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RoutingSchemesPane(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val active = doc.activeRoutingScheme()

    var newSchemeName by rememberSaveable { mutableStateOf("") }
    var showDefaultTargetPicker by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OpticalCard(cornerRadius = 12.dp) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("路由方案", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)

                doc.routingSchemes.forEach { scheme ->
                    val isSelected = scheme.id == active.id
                    Surface(
                        onClick = { scope.launch { onFeedback(actions.onSelectRoutingScheme(scheme.id)) } },
                        shape = RoundedCornerShape(10.dp),
                        color = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f) else ext.wellSurface,
                        border = BorderStroke(
                            if (isSelected) 1.5.dp else 1.dp,
                            if (isSelected) MaterialTheme.colorScheme.primary else ext.hairline,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = scheme.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${scheme.rules.size} 条 · 默认 ${doc.resolveTargetName(scheme.defaultTarget)}",
                                    style = NexusNumericStyles.monoBadge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { scope.launch { onFeedback(actions.onDuplicateRoutingScheme(scheme.id)) } }) {
                                Icon(painterResource(R.drawable.ic_copy), "复制", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                            if (doc.routingSchemes.size > 1) {
                                IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRoutingScheme(scheme.id)) } }) {
                                    Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = newSchemeName,
                        onValueChange = { newSchemeName = it },
                        placeholder = { Text("方案名称") },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    FilledTonalButton(
                        enabled = newSchemeName.isNotBlank(),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.heightIn(min = 48.dp),
                        onClick = {
                            val n = newSchemeName.trim()
                            newSchemeName = ""
                            scope.launch {
                                onFeedback(actions.onCreateRoutingScheme(n, active.domainStrategy, active.defaultTarget))
                            }
                        },
                    ) { Text("新建") }
                }
            }
        }

        OpticalCard(cornerRadius = 12.dp) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("当前方案设置", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                PickerTriggerRow(
                    label = "默认出站",
                    valueText = doc.resolveTargetName(active.defaultTarget),
                    onClick = { showDefaultTargetPicker = true },
                )
                Text("域名策略", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    DOMAIN_STRATEGIES.forEach { (k, l) ->
                        EditorChoiceChip(l, active.domainStrategy.ifBlank { "as-is" } == k) {
                            scope.launch {
                                onFeedback(actions.onUpdateRoutingScheme(active.id, k, active.defaultTarget))
                            }
                        }
                    }
                }
            }
        }
    }

    if (showDefaultTargetPicker) {
        SingleTargetPickerModal(
            title = "选择默认出站",
            options = remember(doc) { buildRoutingTargetOptions(doc) },
            selectedId = active.defaultTarget,
            onSelect = { targetId ->
                scope.launch {
                    onFeedback(actions.onUpdateRoutingScheme(active.id, active.domainStrategy, targetId))
                }
            },
            onDismiss = { showDefaultTargetPicker = false },
        )
    }
}

/**
 * Routing -> Rules (`规则`) pane: rules table + rule-sets manager.
 */
@Composable
internal fun RoutingRulesPane(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onOpenAddRuleModal: () -> Unit,
    onOpenDiagnostics: (() -> Unit)? = null,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val active = doc.activeRoutingScheme()

    var rsTag by rememberSaveable { mutableStateOf("") }
    var rsSource by rememberSaveable { mutableStateOf("remote") }
    var rsFormat by rememberSaveable { mutableStateOf("srs") }
    var rsLocation by rememberSaveable { mutableStateOf("") }
    var rsIntervalMin by rememberSaveable { mutableStateOf("1440") }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OpticalCard(cornerRadius = 12.dp) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onOpenAddRuleModal, shape = RoundedCornerShape(8.dp), modifier = Modifier.weight(1f).heightIn(min = 46.dp)) {
                        Icon(painterResource(R.drawable.ic_add), null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("添加规则")
                    }
                    if (onOpenDiagnostics != null) {
                        OutlinedButton(onClick = onOpenDiagnostics, shape = RoundedCornerShape(8.dp), modifier = Modifier.weight(1f).heightIn(min = 46.dp)) {
                            Icon(painterResource(R.drawable.ic_search), null, Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("规则诊断")
                        }
                    }
                }

                if (active.rules.isEmpty()) {
                    Text("暂无规则", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    active.rules.forEachIndexed { idx, r ->
                        if (idx > 0) HorizontalDivider(color = ext.hairline)
                        val matchSummary = when {
                            r.domains.isNotEmpty() -> r.domains.joinToString(", ")
                            r.ips.isNotEmpty() -> r.ips.joinToString(", ")
                            r.ruleSets.isNotEmpty() -> "@" + r.ruleSets.joinToString(", @")
                            r.androidPackages.isNotEmpty() -> "pkg:" + r.androidPackages.joinToString(",")
                            r.ports.isNotEmpty() -> "port:" + r.ports.joinToString(",")
                            r.protocols.isNotEmpty() -> "proto:" + r.protocols.joinToString(",")
                            else -> r.networks.joinToString(",")
                        }
                        val targetLabel = doc.resolveTargetName(r.target)
                        Row(
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Switch(
                                checked = r.enabled,
                                enabled = !r.locked,
                                onCheckedChange = { en -> scope.launch { onFeedback(actions.onToggleRoutingRule(r.id, en)) } },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(matchSummary.ifBlank { r.id }, style = NexusNumericStyles.monoBadge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(
                                    text = r.scope + if (r.tlsFragment) " · TLS分片" else "",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (r.targetMissing) {
                                StatusPill("目标缺失", ext.dangerContainer, ext.danger)
                            } else {
                                StatusPill(targetLabel, ext.wellSurface, MaterialTheme.colorScheme.primary)
                            }
                            if (!r.locked) {
                                IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRoutingRule(r.id)) } }) {
                                    Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        OpticalCard(cornerRadius = 12.dp) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("规则集", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorChoiceChip("远程", rsSource == "remote") { rsSource = "remote" }
                    EditorChoiceChip("本地", rsSource == "local") { rsSource = "local" }
                    EditorChoiceChip("srs", rsFormat == "srs") { rsFormat = "srs" }
                    EditorChoiceChip("nxmm", rsFormat == "nxmm") { rsFormat = "nxmm" }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(rsTag, { rsTag = it }, label = { Text("标签") }, placeholder = { Text("geosite-cn") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.42f))
                    OutlinedTextField(rsLocation, { rsLocation = it }, label = { Text(if (rsSource == "remote") "URL" else "路径") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.58f))
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(rsIntervalMin, { rsIntervalMin = it.filter(Char::isDigit) }, label = { Text("间隔分") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.45f))
                    FilledTonalButton(
                        enabled = rsTag.isNotBlank() && rsLocation.isNotBlank(),
                        shape = RoundedCornerShape(8.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier.weight(0.55f).heightIn(min = 48.dp),
                        onClick = {
                            val asset = RuleSetAsset(
                                tag = rsTag.trim(),
                                sourceType = rsSource,
                                format = rsFormat,
                                path = if (rsSource == "local") rsLocation.trim() else "",
                                url = if (rsSource == "remote") rsLocation.trim() else "",
                                updateIntervalMs = (rsIntervalMin.toLongOrNull() ?: 1440L) * 60_000L,
                            )
                            rsTag = ""; rsLocation = ""
                            scope.launch { onFeedback(actions.onSaveRuleSetAsset(asset)) }
                        },
                    ) { Text("添加") }
                }

                doc.ruleSets.forEachIndexed { idx, rs ->
                    if (idx > 0) HorizontalDivider(color = ext.hairline)
                    Row(modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusPill("@${rs.tag}", ext.telemetryDownloadContainer, ext.telemetryDownload, mono = true)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(if (rs.sourceType == "remote") rs.url else rs.path, style = NexusNumericStyles.monoBadge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text("${rs.format} · ${rs.sourceType}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRuleSetAsset(rs.tag)) } }) {
                            Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
    }
}
