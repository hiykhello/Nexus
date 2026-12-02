package org.nexus.android.bridge.workspace

import java.io.File

data class ReplacementResult(
    val workspace: WorkspaceDocument,
    val matchedCount: Int,
    val addedCount: Int,
    val removedIds: List<String>,
    val brokenDetourIds: List<String>,
    val abortedEmpty: Boolean = false,
)

/**
 * Fallback 5-tier identity-preserving subscription replacement (used when Core CLI
 * `workspace refresh-subscription` is unavailable in unit tests) + prev-gen-safe orphan secret GC.
 */
object ProfileReplacement {
    fun replaceSubscriptionOutbounds(
        workspace: WorkspaceDocument,
        subscriptionId: String,
        incomingOutbounds: List<WorkspaceOutbound>,
    ): ReplacementResult {
        if (incomingOutbounds.isEmpty()) {
            return ReplacementResult(
                workspace = workspace,
                matchedCount = 0,
                addedCount = 0,
                removedIds = emptyList(),
                brokenDetourIds = findBrokenDetourRefs(workspace),
                abortedEmpty = true,
            )
        }

        val sub = workspace.subscriptions.firstOrNull { it.id == subscriptionId }
        val existingForSub = workspace.outbounds.filter {
            it.subscriptionId == subscriptionId && it.kind == OutboundKind.PROTOCOL
        }
        val preservedOthers = workspace.outbounds.filterNot {
            it.subscriptionId == subscriptionId && it.kind == OutboundKind.PROTOCOL
        }

        val remainingExisting = existingForSub.toMutableList()
        val usedIds = preservedOthers.map { it.id }.toMutableSet()
        val usedTags = preservedOthers.map { it.tag }.toMutableSet().apply {
            add("direct"); add("block"); add(WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
        }
        val defaultDetour = sub?.defaultDetourTarget.orEmpty()
        val candidates = incomingOutbounds.map {
            it.copy(
                subscriptionId = subscriptionId,
                kind = OutboundKind.PROTOCOL,
                detourTarget = it.detourTarget.ifBlank { defaultDetour },
            )
        }
        val matched = arrayOfNulls<WorkspaceOutbound>(candidates.size)
        var matchedCount = 0

        for (tier in 1..5) {
            for (i in candidates.indices) {
                if (matched[i] != null) continue
                val m = findMatchAtTier(tier, candidates[i], remainingExisting)
                if (m != null) {
                    remainingExisting.remove(m)
                    usedIds.add(m.id)
                    usedTags.add(m.tag)
                    matched[i] = m
                    matchedCount++
                }
            }
        }

        val replaced = mutableListOf<WorkspaceOutbound>()
        var addedCount = 0
        for (i in candidates.indices) {
            val candidate = candidates[i]
            val prev = matched[i]
            if (prev != null) {
                replaced.add(
                    candidate.copy(
                        id = prev.id,
                        tag = prev.tag,
                        pinned = prev.pinned,
                        detourTarget = prev.detourTarget.ifBlank { candidate.detourTarget },
                    ),
                )
            } else {
                val baseId = candidate.id.ifBlank { WorkspaceStore.newOutboundId("sub") }
                val uniqueId = WorkspaceStore.makeUniqueId(baseId, usedIds)
                usedIds.add(uniqueId)
                var tag = WorkspaceTags.makeCollisionFreeTag("ob_", uniqueId)
                var suffix = 2
                while (!usedTags.add(tag)) {
                    tag = WorkspaceTags.makeCollisionFreeTag("ob_", "$uniqueId#$suffix")
                    suffix++
                }
                replaced.add(candidate.copy(id = uniqueId, tag = tag))
                addedCount++
            }
        }

        val removedIds = remainingExisting.map { it.id }
        val nextOutbounds = (preservedOthers + replaced).mapIndexed { idx, ob -> ob.copy(sortOrder = idx) }
        val validIds = nextOutbounds.mapTo(hashSetOf()) { it.id }
        val reconciledOutbounds = nextOutbounds.map { ob ->
            if (ob.detourTarget.isNotEmpty() && ob.detourTarget !in validIds) ob.copy(detourBroken = true) else ob
        }
        val reconciledSubs = workspace.subscriptions.map { s ->
            if (s.defaultDetourTarget.isNotEmpty() && s.defaultDetourTarget !in validIds) s.copy(defaultDetourBroken = true) else s
        }
        val reconciledGroups = workspace.groups.map { g ->
            val nextSel = if (g.selectedTarget in removedIds) replaced.firstOrNull()?.id.orEmpty() else g.selectedTarget
            g.copy(selectedTarget = nextSel)
        }
        val nextWorkspace = workspace.copy(
            outbounds = reconciledOutbounds,
            subscriptions = reconciledSubs,
            groups = reconciledGroups,
        )
        return ReplacementResult(
            workspace = nextWorkspace,
            matchedCount = matchedCount,
            addedCount = addedCount,
            removedIds = removedIds,
            brokenDetourIds = findBrokenDetourRefs(nextWorkspace),
            abortedEmpty = false,
        )
    }

    fun filterOutboundsByRegex(
        outbounds: List<WorkspaceOutbound>,
        includeRegex: String,
        excludeRegex: String,
    ): List<WorkspaceOutbound> {
        val inc = includeRegex.trim().takeIf { it.isNotEmpty() }?.let { runCatching { Regex(it) }.getOrNull() }
        val exc = excludeRegex.trim().takeIf { it.isNotEmpty() }?.let { runCatching { Regex(it) }.getOrNull() }
        if (inc == null && exc == null) return outbounds
        return outbounds.filter { item ->
            val label = item.displayName
            (inc == null || inc.containsMatchIn(label)) && (exc == null || !exc.containsMatchIn(label))
        }
    }

    /**
     * Prev-gen-safe fail-closed orphan secret file GC:
     * Only deletes `*.secret`, `*.pem`, and `*.ech` files inside [secretsDir] when [composeOk]
     * is true and the file is in NEITHER [activeSecretFiles] NOR [previousSecretFiles].
     */
    fun gcOrphanSecretFiles(
        secretsDir: File,
        activeSecretFiles: Collection<String>,
        previousSecretFiles: Collection<String> = emptyList(),
        composeOk: Boolean,
    ): List<File> {
        if (!composeOk || !secretsDir.isDirectory) return emptyList()
        val keep = (activeSecretFiles + previousSecretFiles).flatMap { path ->
            val f = File(path)
            listOf(runCatching { f.canonicalPath }.getOrElse { f.absolutePath }, f.name)
        }.toSet()
        val deleted = mutableListOf<File>()
        val managedExts = setOf("secret", "pem", "ech")
        val candidates = secretsDir.listFiles { f -> f.isFile && f.extension.lowercase() in managedExts }.orEmpty()
        for (file in candidates) {
            val canonical = runCatching { file.canonicalPath }.getOrElse { file.absolutePath }
            if (canonical !in keep && file.name !in keep) {
                if (runCatching { file.delete() }.getOrDefault(false)) {
                    deleted.add(file)
                }
            }
        }
        return deleted
    }

    fun findBrokenDetourRefs(workspace: WorkspaceDocument): List<String> {
        val validIds = workspace.outbounds.map { it.id }.toSet()
        val broken = mutableListOf<String>()
        for (ob in workspace.outbounds) {
            if (ob.detourBroken || (ob.detourTarget.isNotEmpty() && ob.detourTarget !in validIds)) {
                broken.add("${ob.id}->${ob.detourTarget}")
            }
        }
        for (sub in workspace.subscriptions) {
            if (sub.defaultDetourBroken || (sub.defaultDetourTarget.isNotEmpty() && sub.defaultDetourTarget !in validIds)) {
                broken.add("sub:${sub.id}->${sub.defaultDetourTarget}")
            }
        }
        return broken
    }

    private fun findMatchAtTier(tier: Int, incoming: WorkspaceOutbound, pool: List<WorkspaceOutbound>): WorkspaceOutbound? {
        val inc = incoming.node
        return when (tier) {
            1 -> pool.firstOrNull { ex -> fullTransportCredentialMatch(inc, ex.node) && ex.name == incoming.name }
            2 -> pool.firstOrNull { ex -> fullTransportCredentialMatch(inc, ex.node) }
            3 -> pool.firstOrNull { ex ->
                endpointMatch(inc, ex.node) &&
                    inc.transport.type.equals(ex.node.transport.type, ignoreCase = true) &&
                    ex.name == incoming.name
            }
            4 -> pool.filter { ex -> endpointMatch(inc, ex.node) }.singleOrNull()
            5 -> if (incoming.name.isNotBlank()) {
                pool.filter { ex -> ex.name == incoming.name && inc.protocol.equals(ex.node.protocol, ignoreCase = true) }.singleOrNull()
            } else null
            else -> null
        }
    }

    private fun endpointMatch(a: NodeConfig, b: NodeConfig): Boolean =
        a.protocol.equals(b.protocol, ignoreCase = true) &&
            a.server.equals(b.server, ignoreCase = true) &&
            a.port == b.port

    private fun fullTransportCredentialMatch(a: NodeConfig, b: NodeConfig): Boolean =
        endpointMatch(a, b) &&
            a.username == b.username &&
            a.password == b.password &&
            a.tls.sni.equals(b.tls.sni, ignoreCase = true) &&
            a.transport.type.equals(b.transport.type, ignoreCase = true) &&
            a.transport.path == b.transport.path
}
