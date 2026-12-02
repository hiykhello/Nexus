package org.nexus.android.ui

import org.nexus.android.bridge.workspace.ClientDatabaseSchemaException
import org.nexus.android.bridge.workspace.CorruptDatabaseSchemaException
import org.nexus.android.bridge.workspace.UnsupportedDatabaseVersionException

internal fun formatClientDbSchemaError(err: ClientDatabaseSchemaException): String = when (err) {
    is UnsupportedDatabaseVersionException ->
        "数据库版本不兼容 (v${err.actualVersion}，需 v${err.expectedVersion})"
    is CorruptDatabaseSchemaException ->
        "数据库结构损坏"
    else ->
        err.message?.take(64)?.ifBlank { "数据库异常" } ?: "数据库异常"
}

internal fun WorkspaceCoordinator.recordStorageError(err: ClientDatabaseSchemaException): String {
    val reason = formatClientDbSchemaError(err)
    storageBlockReason = reason
    return reason
}

internal fun WorkspaceCoordinator.blockedState(): WorkspaceUiState = WorkspaceUiState(
    storageError = storageBlockReason,
)

internal suspend fun WorkspaceCoordinator.guardWorkspaceMutation(
    block: suspend () -> Pair<WorkspaceUiState, String>,
): Pair<WorkspaceUiState, String> {
    if (isStorageBlocked) return blockedState() to "存储已锁定 · $storageBlockReason"
    return try {
        block()
    } catch (err: ClientDatabaseSchemaException) {
        val reason = recordStorageError(err)
        blockedState() to "存储已锁定 · $reason"
    }
}

internal suspend fun WorkspaceCoordinator.guardWorkspaceState(
    block: suspend () -> WorkspaceUiState,
): WorkspaceUiState {
    if (isStorageBlocked) return blockedState()
    return try {
        block()
    } catch (err: ClientDatabaseSchemaException) {
        recordStorageError(err)
        blockedState()
    }
}
