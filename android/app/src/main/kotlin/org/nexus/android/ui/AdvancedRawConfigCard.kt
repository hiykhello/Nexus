package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Settings -> Advanced -> Raw Config (`原始配置`) manager.
 * Strictly isolated here — NEVER surfaced in Overview / Proxies / Routing / Traffic normal tabs.
 */
@Composable
internal fun AdvancedRawConfigCard(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val activeRawId = doc.activeRawConfigId

    var showEditor by remember { mutableStateOf(false) }
    var editingRaw by remember { mutableStateOf<RawConfigItem?>(null) }

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("高级 · 原始配置", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                FilledTonalButton(
                    onClick = { editingRaw = null; showEditor = true },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) { Text("新增") }
            }

            if (doc.rawConfigs.isEmpty()) {
                Text("无原始配置", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                doc.rawConfigs.forEach { rc ->
                    val active = rc.id == activeRawId
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (active) ext.warningContainer else ext.wellSurface,
                        border = BorderStroke(1.dp, if (active) ext.warning.copy(alpha = 0.55f) else ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = rc.displayName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                val flags = buildList {
                                    if (active) add("运行中")
                                    if (rc.untrusted) add("非信任源")
                                    if (rc.overrideDns) add("覆盖 DNS")
                                }.joinToString(" · ")
                                if (flags.isNotEmpty()) {
                                    Text(flags, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                            if (active) {
                                OutlinedButton(
                                    onClick = { scope.launch { onFeedback(actions.onExitRawConfig()) } },
                                    shape = RoundedCornerShape(999.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                ) { Text("退出") }
                            } else {
                                FilledTonalButton(
                                    onClick = { scope.launch { onFeedback(actions.onActivateRawConfig(rc.id)) } },
                                    shape = RoundedCornerShape(999.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                ) { Text("启用") }
                            }
                            IconButton(onClick = { editingRaw = rc; showEditor = true }) {
                                Icon(painterResource(R.drawable.ic_edit), "编辑", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                            IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRawConfig(rc.id)) } }) {
                                Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }
    }

    if (showEditor) {
        RawConfigEditorSheet(
            editingRaw = editingRaw,
            onSave = { item, isEdit ->
                scope.launch {
                    onFeedback(actions.onSaveRawConfig(item, isEdit))
                    showEditor = false
                }
            },
            onDismiss = { showEditor = false },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RawConfigEditorSheet(
    editingRaw: RawConfigItem?,
    onSave: (RawConfigItem, Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val isEdit = editingRaw != null
    val ext = NexusTheme.colors
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var name by remember(editingRaw) { mutableStateOf(editingRaw?.name ?: "") }
    var kdl by remember(editingRaw) { mutableStateOf(editingRaw?.kdl ?: "") }
    var untrusted by remember(editingRaw) { mutableStateOf(editingRaw?.untrusted ?: false) }
    var overrideDns by remember(editingRaw) { mutableStateOf(editingRaw?.overrideDns ?: false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 18.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(if (isEdit) "编辑原始配置" else "新增原始配置", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                IconButton(onClick = onDismiss) {
                    Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
                }
            }
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("名称") },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = kdl,
                onValueChange = { kdl = it },
                label = { Text("配置内容") },
                textStyle = NexusNumericStyles.codeBlock,
                shape = RoundedCornerShape(8.dp),
                minLines = 7,
                maxLines = 14,
                modifier = Modifier.fillMaxWidth(),
            )
            Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorSwitchRow("非信任源", untrusted) { untrusted = it }
                    HorizontalDivider(color = ext.hairline)
                    EditorSwitchRow("覆盖 DNS", overrideDns) { overrideDns = it }
                }
            }
            Button(
                enabled = kdl.isNotBlank(),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                onClick = {
                    val item = RawConfigItem(
                        id = editingRaw?.id ?: WorkspaceStore.newRawConfigId(),
                        name = name.trim().ifEmpty { "原始配置" },
                        subscriptionId = editingRaw?.subscriptionId.orEmpty(),
                        untrusted = untrusted,
                        overrideDns = overrideDns,
                        kdl = kdl.trim(),
                    )
                    onSave(item, isEdit)
                },
            ) { Text("保存", fontWeight = FontWeight.Bold) }
        }
    }
}
