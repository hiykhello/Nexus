package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.ui.theme.NexusTheme

private val ROUTE_MATCH_OPTIONS = listOf(
    "domain-suffix" to "域名后缀",
    "domain" to "完整域名",
    "ip-cidr" to "IP CIDR",
    "rule-set" to "规则集",
    "port" to "端口",
    "protocol" to "协议",
    "network" to "传输层",
    "android_packages" to "应用包名",
)

/**
 * Focused Add Routing Rule Modal Bottom Sheet (Workspace v2, 100% KDL-unaware).
 * Target picker uses virtualized `SingleTargetPickerModal` supporting any group/outbound/`direct`/`block`.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun RuleDnsModalSheet(
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    workspaceActions: WorkspaceUiActions = WorkspaceUiActions(),
    onResultFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))

    var routeMatchType by rememberSaveable { mutableStateOf("domain-suffix") }
    var routePattern by rememberSaveable { mutableStateOf("") }
    var selectedTarget by rememberSaveable { mutableStateOf(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) }
    var routeTlsFragment by rememberSaveable { mutableStateOf(false) }
    var showTargetPicker by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var inlineError by remember { mutableStateOf("") }

    val targetLabel = remember(selectedTarget, workspaceState.document) {
        workspaceState.document.resolveTargetName(selectedTarget)
    }

    ModalBottomSheet(
        onDismissRequest = { if (!busy) onDismiss() },
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 22.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(painterResource(R.drawable.ic_rule), null, tint = primary, modifier = Modifier.size(18.dp))
                Text("添加规则", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                IconButton(onClick = { if (!busy) onDismiss() }) {
                    Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
                }
            }

            Text("匹配类型", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                ROUTE_MATCH_OPTIONS.forEach { (key, label) ->
                    ModalSelectPill(label, routeMatchType == key) { routeMatchType = key; inlineError = "" }
                }
            }

            val hint = when (routeMatchType) {
                "ip-cidr" -> "192.168.1.0/24"
                "rule-set" -> "geosite-cn"
                "port" -> "443, 80"
                "protocol" -> "tls, quic"
                "network" -> "udp"
                "android_packages" -> "com.android.chrome"
                "domain" -> "api.github.com"
                else -> "openai.com"
            }
            OutlinedTextField(
                value = routePattern,
                onValueChange = { routePattern = it; inlineError = "" },
                label = { Text(if (routeMatchType == "android_packages") "应用包名" else "匹配值", maxLines = 1) },
                placeholder = { Text(hint, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                shape = RoundedCornerShape(12.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            PickerTriggerRow(
                label = "分流目标",
                valueText = targetLabel,
                onClick = { showTargetPicker = true },
            )

            Surface(shape = RoundedCornerShape(12.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    EditorSwitchRow("TLS 分片", routeTlsFragment) { routeTlsFragment = it }
                }
            }

            if (inlineError.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ext.dangerContainer,
                    border = BorderStroke(1.dp, ext.danger.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(inlineError, style = MaterialTheme.typography.bodySmall, color = ext.danger, modifier = Modifier.padding(10.dp))
                }
            }

            Spacer(Modifier.height(2.dp))
            Button(
                onClick = {
                    val items = routePattern.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    if (items.isEmpty()) {
                        inlineError = "请输入匹配值"
                        return@Button
                    }
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    busy = true
                    inlineError = ""
                    scope.launch {
                        val rule = RoutingRuleItem(
                            id = WorkspaceStore.newRuleId(),
                            enabled = true,
                            scope = if (routeMatchType in setOf("android_packages", "ip-cidr", "port", "protocol", "network")) "routing_only" else "both",
                            target = selectedTarget,
                            domains = when (routeMatchType) {
                                "domain-suffix" -> items.map { "domain:${it.removePrefix(".")}" }
                                "domain" -> items.map { "full:$it" }
                                else -> emptyList()
                            },
                            ips = if (routeMatchType == "ip-cidr") items else emptyList(),
                            ruleSets = if (routeMatchType == "rule-set") items.map { it.removePrefix("@") } else emptyList(),
                            ports = if (routeMatchType == "port") items else emptyList(),
                            protocols = if (routeMatchType == "protocol") items else emptyList(),
                            networks = if (routeMatchType == "network") items else emptyList(),
                            androidPackages = if (routeMatchType == "android_packages") items else emptyList(),
                            tlsFragment = routeTlsFragment,
                        )
                        val note = workspaceActions.onAddRoutingRule(rule)
                        busy = false
                        onResultFeedback(note.ifBlank { "已添加" })
                        onDismiss()
                    }
                },
                enabled = !busy && routePattern.trim().isNotEmpty(),
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                Text(
                    text = if (busy) "保存中…" else "保存",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }

    if (showTargetPicker) {
        SingleTargetPickerModal(
            title = "选择分流目标",
            options = remember(workspaceState.document) { buildRoutingTargetOptions(workspaceState.document) },
            selectedId = selectedTarget,
            onSelect = { selectedTarget = it },
            onDismiss = { showTargetPicker = false },
        )
    }
}

@Composable
private fun ModalSelectPill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val accent = MaterialTheme.colorScheme.primary
    Surface(
        onClick = onClick,
        modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 38.dp),
        shape = RoundedCornerShape(999.dp),
        color = if (selected) accent.copy(alpha = if (ext.isDark) 0.24f else 0.14f) else ext.wellSurface,
        border = BorderStroke(if (selected) 1.2.dp else 1.dp, if (selected) accent.copy(alpha = 0.72f) else ext.hairline),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 13.dp, vertical = 9.dp),
        )
    }
}
