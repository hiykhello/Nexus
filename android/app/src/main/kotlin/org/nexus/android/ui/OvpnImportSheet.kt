package org.nexus.android.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.ui.theme.NexusTheme

/**
 * OpenVPN `.ovpn` profile importer sheet (delegates to Core `convert-config --from ovpn`).
 * Supports picking a `.ovpn` file via SAF or pasting raw `.ovpn` text.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun OvpnImportSheet(
    onImportOvpn: suspend (content: String, nameHint: String) -> String,
    onFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var nameHint by remember { mutableStateOf("") }
    var rawText by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var importing by remember { mutableStateOf(false) }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val content = context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val displayName = queryFileDisplayName(context, uri).substringBeforeLast('.')
            if (content.isBlank()) {
                errorMsg = "所选 .ovpn 文件为空"
            } else {
                rawText = content
                if (nameHint.isBlank() && displayName.isNotBlank()) nameHint = displayName
                errorMsg = ""
            }
        }.onFailure { err ->
            errorMsg = "读取失败: ${err.message ?: err.javaClass.simpleName}"
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!importing) onDismiss() },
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
                Text(
                    text = "导入 OpenVPN (.ovpn)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { if (!importing) onDismiss() }) {
                    Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
                }
            }

            OutlinedButton(
                enabled = !importing,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth(),
                onClick = { filePicker.launch(arrayOf("*/*")) },
            ) {
                Text("选择本地 .ovpn 文件", fontWeight = FontWeight.SemiBold)
            }

            OutlinedTextField(
                value = nameHint,
                onValueChange = { nameHint = it },
                label = { Text("节点名称 (可选)") },
                placeholder = { Text("例如 Corp-VPN") },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = rawText,
                onValueChange = { rawText = it; errorMsg = "" },
                label = { Text(".ovpn 配置内容") },
                placeholder = { Text("client\ndev tun\nproto udp\nremote vpn.example.com 1194") },
                shape = RoundedCornerShape(8.dp),
                minLines = 6,
                maxLines = 12,
                modifier = Modifier.fillMaxWidth(),
            )

            if (errorMsg.isNotEmpty()) {
                Surface(shape = RoundedCornerShape(8.dp), color = ext.dangerContainer, modifier = Modifier.fillMaxWidth()) {
                    Text(errorMsg, style = MaterialTheme.typography.bodySmall, color = ext.danger, modifier = Modifier.padding(10.dp))
                }
            }

            Button(
                enabled = !importing && rawText.isNotBlank(),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                onClick = {
                    importing = true
                    errorMsg = ""
                    scope.launch {
                        val msg = onImportOvpn(rawText, nameHint.trim())
                        importing = false
                        if (msg.contains("失败")) {
                            errorMsg = msg
                        } else {
                            onFeedback(msg)
                            onDismiss()
                        }
                    }
                },
            ) {
                Text(if (importing) "正在转换…" else "转换并导入", fontWeight = FontWeight.Bold)
            }
        }
    }
}

private fun queryFileDisplayName(context: android.content.Context, uri: Uri): String =
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0).orEmpty() else ""
        }.orEmpty()
    }.getOrDefault("")
