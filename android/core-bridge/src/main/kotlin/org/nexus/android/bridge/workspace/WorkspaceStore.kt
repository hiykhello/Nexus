package org.nexus.android.bridge.workspace

import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.util.UUID

/**
 * Unified SQLite 3 (WAL)-backed store for Layer 1 portable Workspace v2 documents,
 * with race-free first-launch default initialization and on-demand `0600` JSON
 * materialization for Core CLI invocations and E2EE sync.
 */
class WorkspaceStore(
    val rootDir: File,
    val db: NexusClientDatabase = NexusClientDatabase.inMemory(),
) {
    fun loadOrInit(): WorkspaceDocument {
        db.loadWorkspace()?.let { return it }
        val initial = WorkspaceDocument(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = 1L,
            updatedAtMs = System.currentTimeMillis(),
            groups = listOf(WorkspaceDefaults.canonicalProxyGroup()),
            routingSchemes = WorkspaceDefaults.defaultRoutingSchemes(),
        )
        db.saveWorkspaceIfEmpty(initial)
        return db.loadWorkspace() ?: initial
    }

    fun save(doc: WorkspaceDocument, bumpRevision: Boolean = true): WorkspaceDocument {
        val persisted = doc.copy(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = if (bumpRevision) (doc.revision + 1L).coerceAtLeast(1L) else doc.revision.coerceAtLeast(1L),
            updatedAtMs = System.currentTimeMillis(),
        )
        db.saveWorkspace(persisted)
        return persisted
    }

    fun listOutboundSummaries(): List<OutboundSummary> {
        if (!db.hasWorkspaceData()) loadOrInit()
        return db.listOutboundSummaries()
    }

    fun updateGroupSelectedTarget(groupId: String, selectedTarget: String) {
        db.updateGroupSelectedTarget(groupId, selectedTarget)
    }

    fun writeCoreInputFile(targetFile: File, doc: WorkspaceDocument = loadOrInit()): File {
        val encoded = WorkspaceJsonCodec.encode(doc, indentSpaces = 2)
        SecretFileIO.atomicWriteSecret0600(targetFile, encoded)
        return targetFile
    }

    fun exportPortableJson(doc: WorkspaceDocument = loadOrInit()): String =
        WorkspaceJsonCodec.encode(doc, indentSpaces = 2)

    fun importPortableJson(rawJson: String, bumpRevision: Boolean = true): WorkspaceDocument {
        val decoded = WorkspaceJsonCodec.decode(rawJson)
        return save(decoded, bumpRevision = bumpRevision)
    }

    companion object {
        fun newOutboundId(prefix: String = "ob"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newGroupId(prefix: String = "grp"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newSchemeId(prefix: String = "rs"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newRawConfigId(prefix: String = "raw"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newRuleId(prefix: String = "rule"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun makeUniqueId(base: String, existing: Set<String>): String {
            var candidate = SecretFileIO.sanitizeId(base)
            var suffix = 2
            while (candidate in existing) {
                candidate = "${SecretFileIO.sanitizeId(base)}-$suffix"
                suffix++
            }
            return candidate
        }
    }
}
