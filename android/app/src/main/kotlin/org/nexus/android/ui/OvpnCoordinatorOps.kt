package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.workspace.OvpnImportBridge
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import java.io.File

/**
 * Core-powered OpenVPN `.ovpn` profile import extension for [WorkspaceCoordinator].
 * Delegates conversion to `nexus convert-config --from ovpn --emit-nodes-json --secrets-dir <dir>`.
 */
suspend fun WorkspaceCoordinator.importOvpnConfig(
    content: String,
    nameHint: String = "ovpn",
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val trimmed = content.trim()
    if (trimmed.isEmpty()) {
        return@guardWorkspaceMutation loadInitialState() to ".ovpn 内容为空"
    }
    val secretsDir = storagePaths?.secretsDir ?: File(socketPaths.dataDir, "secrets")
    val converted = composer.convertOvpn(trimmed, secretsDir)
    if (!converted.ok || converted.nodes.isEmpty()) {
        val reason = converted.errors.firstOrNull() ?: "格式无效"
        return@guardWorkspaceMutation loadInitialState() to ".ovpn 导入失败: $reason"
    }
    val (lastItem, addedCount) = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val ids = doc.outbounds.map { it.id }.toMutableSet()
        val added = OvpnImportBridge.toWorkspaceOutbounds(
            result = converted,
            fallbackName = nameHint.ifBlank { "ovpn" },
            existingIds = ids,
            baseSortOrder = doc.outbounds.size,
        )
        val last = added.last()
        val nextGroups = doc.groups.map { g ->
            if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID && g.selectedTarget.isBlank()) {
                g.copy(selectedTarget = last.id)
            } else g
        }
        workspaceStore.save(doc.copy(outbounds = doc.outbounds + added, groups = nextGroups))
        last to added.size
    }
    if (running) reloadCurrentRunning()
    val msg = if (addedCount > 1) "已导入 $addedCount 个 OpenVPN 端点" else "已导入 OpenVPN · ${lastItem.displayName}"
    loadInitialState() to msg
}
