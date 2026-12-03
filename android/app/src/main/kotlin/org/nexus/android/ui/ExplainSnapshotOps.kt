package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.core.CoreValidationResult
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.WorkspaceSyncBridge
import java.io.File
import java.util.UUID

private val KDL_INBOUND_TAG_REGEX = Regex("""(?m)^\s*inbound\s+"([^"]+)"\s+type=""")

/**
 * Extracts the active inbound tag declared inside [kdl], preferring [preferred] when it exists
 * in the snapshot so `nexus explain-rule --inbound` always matches that exact snapshot file.
 */
internal fun extractInboundTagFromKdl(kdl: String, preferred: String = ""): String {
    val tags = KDL_INBOUND_TAG_REGEX.findAll(kdl).map { it.groupValues[1] }.toList()
    if (tags.isEmpty()) return preferred.trim()
    val pref = preferred.trim()
    return if (pref.isNotEmpty() && pref in tags) pref else tags.first()
}

/**
 * Prepares an isolated, unique KDL snapshot and its matching inbound tag for Rule Explain.
 * Offline explain composes directly into unique temp/output files (never touching shared compose
 * paths or BootReceiver files), while online explain snapshots the active config and derives
 * the inbound tag from that snapshot.
 */
internal suspend fun WorkspaceCoordinator.prepareExplainSnapshot(
    running: Boolean,
): Pair<File, String>? = withContext(Dispatchers.IO) {
    if (isStorageBlocked) return@withContext null
    composeMutex.withLock {
        val snapshot = File(socketPaths.runtimeDir, ".explain-${UUID.randomUUID()}.kdl")
        snapshot.parentFile?.mkdirs()
        if (!running || !socketPaths.composedConfigFile.isFile) {
            val composed = composeForLaunchLocked(emitKdlFile = snapshot, updateLastCompose = false)
            if (!composed.ok || !snapshot.isFile) {
                WorkspaceSyncBridge.wipeAndDelete(snapshot)
                return@withLock null
            }
            val kdl = runCatching { snapshot.readText(Charsets.UTF_8) }.getOrNull()
            if (kdl == null) {
                WorkspaceSyncBridge.wipeAndDelete(snapshot)
                return@withLock null
            }
            return@withLock snapshot to extractInboundTagFromKdl(kdl, preferred = composed.activeInboundTag)
        }
        val kdl = runCatching { socketPaths.composedConfigFile.readText(Charsets.UTF_8) }.getOrNull()
            ?: return@withLock null
        val inbound = extractInboundTagFromKdl(kdl, preferred = lastCompose.activeInboundTag)
        if (inbound.isBlank()) {
            val composed = composeForLaunchLocked(emitKdlFile = snapshot, updateLastCompose = false)
            if (!composed.ok || !snapshot.isFile) {
                WorkspaceSyncBridge.wipeAndDelete(snapshot)
                return@withLock null
            }
            val freshKdl = runCatching { snapshot.readText(Charsets.UTF_8) }.getOrDefault("")
            return@withLock snapshot to extractInboundTagFromKdl(freshKdl, preferred = composed.activeInboundTag)
        }
        SecretFileIO.atomicWriteSecret0600(snapshot, kdl)
        snapshot to inbound
    }
}

suspend fun WorkspaceCoordinator.explainRule(
    target: String,
    routeMode: String,
    running: Boolean,
): CoreValidationResult? {
    val (snapshot, inbound) = prepareExplainSnapshot(running) ?: return null
    return try {
        supervisor.explainRule(snapshot, inbound, target, routeMode)
    } finally {
        WorkspaceSyncBridge.wipeAndDelete(snapshot)
    }
}
