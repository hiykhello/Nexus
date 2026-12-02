package org.nexus.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Settings -> Storage card (`docs/platform/cross-platform-os-boundaries.md` §3.6 & §4):
 * - Displays standardized internal paths (`data`, `cache`, `logs`) and byte breakdown
 * - Clear Cache + SAF Export / Import Backup
 * - Strictly NO external Core binary path override or arbitrary directory override (Android W^X)
 */
@Composable
internal fun StorageSettingsCard(
    storage: StorageInfoUi,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("存储与备份", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                StatusPill(
                    text = formatTrafficBytes(storage.usage.totalBytes),
                    containerColor = ext.insetSurface,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    mono = true,
                )
            }

            Surface(shape = RoundedCornerShape(10.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StoragePathRow("数据", formatTrafficBytes(storage.usage.dataBytes), storage.dataPath)
                    HorizontalDivider(color = ext.hairline)
                    StoragePathRow("缓存", formatTrafficBytes(storage.usage.cacheBytes), storage.cachePath)
                    HorizontalDivider(color = ext.hairline)
                    StoragePathRow("日志", formatTrafficBytes(storage.usage.logsBytes), storage.logsPath)
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { scope.launch { onFeedback(actions.onClearCache()) } },
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text("清理缓存", maxLines = 1) }
                FilledTonalButton(
                    onClick = actions.onRequestExportBackup,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text("导出备份", maxLines = 1) }
                OutlinedButton(
                    onClick = actions.onRequestImportBackup,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text("导入备份", maxLines = 1) }
            }
        }
    }
}

@Composable
private fun StoragePathRow(
    label: String,
    sizeText: String,
    path: String,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Text(label, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
            Text(sizeText, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (path.isNotBlank()) {
            Text(
                text = path,
                style = NexusNumericStyles.monoBadge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
