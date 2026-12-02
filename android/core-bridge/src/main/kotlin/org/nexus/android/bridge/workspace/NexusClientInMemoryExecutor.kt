package org.nexus.android.bridge.workspace

import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-Kotlin transactional in-memory [SqlExecutor] for local JVM JUnit tests (zero Robolectric):
 * preserves exact Workspace v2 relational semantics including `ON DELETE CASCADE` on
 * `outbound_payloads`, atomic rollback, and fail-closed `user_version != 2` validation.
 */
internal class InMemorySqlExecutor(
    override val dbFile: File? = null,
    userVersion: Int = NexusClientSchema.SCHEMA_VERSION,
    preexistingObjectsOnV0: Collection<String> = emptyList(),
    existingTablesOnV2: Set<String> = NexusClientSchema.REQUIRED_V2_TABLES,
    existingColumnsOnV2: Map<String, Set<String>> = NexusClientSchema.REQUIRED_V2_COLUMNS,
    deferValidation: Boolean = false,
) : SqlExecutor {
    private val lock = Any()
    private val configuredVersion = userVersion
    private val configuredPreexistingObjects = preexistingObjectsOnV0.toList()
    private val configuredTables = existingTablesOnV2.toSet()
    private val configuredColumns = existingColumnsOnV2.mapValues { it.value.toSet() }
    private var schemaValidated = false
    private val outbounds = linkedMapOf<String, OutboundIndexRow>()
    private val outboundPayloads = linkedMapOf<String, String>()
    private val groups = linkedMapOf<String, GroupRow>()
    private val subscriptions = linkedMapOf<String, SubscriptionRow>()
    private val routingSchemes = linkedMapOf<String, RoutingSchemeRow>()
    private val rawConfigs = linkedMapOf<String, RawConfigRow>()
    private val workspaceMeta = linkedMapOf<String, String>()
    private val nodeTelemetry = linkedMapOf<String, NodeTelemetryRecord>()
    private val trafficLedger = linkedMapOf<Pair<Long, String>, TrafficLedgerEntry>()
    private val hostKv = linkedMapOf<String, String>()

    internal val payloadReads = AtomicInteger(0)
    internal val readTransactions = AtomicInteger(0)
    internal val shrinkCalls = AtomicInteger(0)

    init {
        if (!deferValidation) ensureSchemaValid()
    }

    private fun ensureSchemaValid() {
        if (schemaValidated) return
        when (configuredVersion) {
            0 -> {
                NexusClientSchema.verifyFreshUserVersionZero(configuredPreexistingObjects)
                NexusClientSchema.verifyRequiredTables(configuredTables)
                NexusClientSchema.verifyRequiredColumns(configuredColumns)
            }
            NexusClientSchema.SCHEMA_VERSION -> {
                NexusClientSchema.verifyRequiredTables(configuredTables)
                NexusClientSchema.verifyRequiredColumns(configuredColumns)
            }
            else -> throw UnsupportedDatabaseVersionException(configuredVersion, NexusClientSchema.SCHEMA_VERSION)
        }
        schemaValidated = true
        touchDbFile0600()
    }

    private fun touchDbFile0600() {
        val f = dbFile ?: return
        f.parentFile?.let { p -> p.mkdirs(); SecretFileIO.restrictDir0700(p) }
        if (!f.exists()) SecretFileIO.atomicWriteSecret0600(f, "") else SecretFileIO.restrictFile0600(f)
    }

    override fun <T> inTransaction(block: () -> T): T = synchronized(lock) {
        ensureSchemaValid()
        val snapOb = LinkedHashMap(outbounds)
        val snapPayloads = LinkedHashMap(outboundPayloads)
        val snapGroups = LinkedHashMap(groups)
        val snapSubs = LinkedHashMap(subscriptions)
        val snapSchemes = LinkedHashMap(routingSchemes)
        val snapRaw = LinkedHashMap(rawConfigs)
        val snapMeta = LinkedHashMap(workspaceMeta)
        val snapTel = LinkedHashMap(nodeTelemetry)
        val snapTraffic = LinkedHashMap(trafficLedger)
        val snapHost = LinkedHashMap(hostKv)
        try {
            val res = block()
            touchDbFile0600()
            res
        } catch (t: Throwable) {
            outbounds.clear(); outbounds.putAll(snapOb)
            outboundPayloads.clear(); outboundPayloads.putAll(snapPayloads)
            groups.clear(); groups.putAll(snapGroups)
            subscriptions.clear(); subscriptions.putAll(snapSubs)
            routingSchemes.clear(); routingSchemes.putAll(snapSchemes)
            rawConfigs.clear(); rawConfigs.putAll(snapRaw)
            workspaceMeta.clear(); workspaceMeta.putAll(snapMeta)
            nodeTelemetry.clear(); nodeTelemetry.putAll(snapTel)
            trafficLedger.clear(); trafficLedger.putAll(snapTraffic)
            hostKv.clear(); hostKv.putAll(snapHost)
            throw t
        }
    }

    override fun <T> inReadTransaction(block: () -> T): T = synchronized(lock) {
        ensureSchemaValid()
        readTransactions.incrementAndGet()
        block()
    }

    override fun hasWorkspaceData(): Boolean = synchronized(lock) {
        ensureSchemaValid()
        workspaceMeta.isNotEmpty() || outbounds.isNotEmpty() || groups.isNotEmpty() ||
            subscriptions.isNotEmpty() || routingSchemes.isNotEmpty() || rawConfigs.isNotEmpty()
    }

    override fun listOutboundsSummaries(): List<OutboundSummary> = synchronized(lock) {
        outbounds.values
            .sortedWith(compareBy<OutboundIndexRow> { it.sortOrder }.thenBy { it.id })
            .map { r ->
                OutboundSummary(
                    id = r.id, tag = r.tag, name = r.name, subscriptionId = r.subscriptionId,
                    kind = OutboundKind.fromWire(r.kind), protocol = r.protocol, server = r.server,
                    port = r.port, detourTarget = r.detourTarget, detourBroken = r.detourBroken,
                    pinned = r.pinned, sortOrder = r.sortOrder, updatedAtMs = r.updatedAt,
                )
            }
    }

    override fun listOutboundsWithPayloads(): List<Pair<OutboundIndexRow, String>> = synchronized(lock) {
        payloadReads.incrementAndGet()
        outbounds.values
            .sortedWith(compareBy<OutboundIndexRow> { it.sortOrder }.thenBy { it.id })
            .mapNotNull { row -> outboundPayloads[row.id]?.let { row to it } }
    }

    override fun replaceOutbounds(indexRows: List<OutboundIndexRow>, payloads: Map<String, String>) = synchronized(lock) {
        val keepIds = indexRows.mapTo(hashSetOf()) { it.id }
        val removed = outbounds.keys.filter { it !in keepIds }
        for (id in removed) {
            outbounds.remove(id)
            outboundPayloads.remove(id)
        }
        val usedTags = hashSetOf<String>()
        for (r in indexRows) {
            require(usedTags.add(r.tag)) { "Duplicate outbound tag: ${r.tag}" }
            outbounds[r.id] = r
            outboundPayloads[r.id] = payloads[r.id].orEmpty()
        }
    }

    override fun setOutboundPinned(outboundId: String, pinned: Boolean) = synchronized(lock) {
        outbounds[outboundId]?.let { outbounds[outboundId] = it.copy(pinned = pinned) }
        Unit
    }

    internal fun hasPayloadRow(outboundId: String): Boolean = synchronized(lock) {
        outboundPayloads.containsKey(outboundId)
    }

    override fun listGroups(): List<GroupRow> = synchronized(lock) {
        groups.values.sortedWith(compareBy<GroupRow> { it.sortOrder }.thenBy { it.id })
    }

    override fun replaceGroups(rows: List<GroupRow>) = synchronized(lock) {
        val usedTags = hashSetOf<String>()
        rows.forEach { require(usedTags.add(it.tag)) { "Duplicate group tag: ${it.tag}" } }
        groups.clear()
        rows.forEach { groups[it.id] = it }
    }

    override fun updateGroupSelectedTarget(groupId: String, selectedTarget: String, payloadJson: String, updatedAt: Long) = synchronized(lock) {
        groups[groupId]?.let {
            groups[groupId] = it.copy(selectedTarget = selectedTarget, payloadJson = payloadJson, updatedAt = updatedAt)
        }
        Unit
    }

    override fun listSubscriptions(): List<SubscriptionRow> = synchronized(lock) {
        subscriptions.values.sortedWith(compareBy<SubscriptionRow> { it.sortOrder }.thenBy { it.id })
    }

    override fun replaceSubscriptions(rows: List<SubscriptionRow>) = synchronized(lock) {
        subscriptions.clear()
        rows.forEach { subscriptions[it.id] = it }
    }

    override fun listRoutingSchemes(): List<RoutingSchemeRow> = synchronized(lock) {
        routingSchemes.values.sortedWith(compareBy<RoutingSchemeRow> { it.sortOrder }.thenBy { it.id })
    }

    override fun replaceRoutingSchemes(rows: List<RoutingSchemeRow>) = synchronized(lock) {
        routingSchemes.clear()
        rows.forEach { routingSchemes[it.id] = it }
    }

    override fun listRawConfigs(): List<RawConfigRow> = synchronized(lock) {
        rawConfigs.values.sortedBy { it.id }
    }

    override fun replaceRawConfigs(rows: List<RawConfigRow>) = synchronized(lock) {
        rawConfigs.clear()
        rows.forEach { rawConfigs[it.id] = it }
    }

    override fun getWorkspaceMeta(): Map<String, String> = synchronized(lock) { LinkedHashMap(workspaceMeta) }

    override fun replaceWorkspaceMeta(entries: Map<String, String>) = synchronized(lock) {
        workspaceMeta.clear()
        workspaceMeta.putAll(entries)
    }

    override fun listNodeTelemetry(): List<NodeTelemetryRecord> = synchronized(lock) {
        nodeTelemetry.values.toList()
    }

    override fun replaceNodeTelemetry(rows: List<NodeTelemetryRecord>) = synchronized(lock) {
        nodeTelemetry.clear()
        rows.forEach { nodeTelemetry[it.outboundId] = it }
    }

    override fun upsertNodeTelemetry(row: NodeTelemetryRecord) = synchronized(lock) {
        nodeTelemetry[row.outboundId] = row
    }

    override fun updateNodeLatency(outboundId: String, latencyMs: Long, testedAtMs: Long) = synchronized(lock) {
        val existing = nodeTelemetry[outboundId]
        if (existing != null) {
            nodeTelemetry[outboundId] = existing.copy(latencyMs = latencyMs, testedAtMs = testedAtMs)
        } else {
            nodeTelemetry[outboundId] = NodeTelemetryRecord(
                outboundId = outboundId,
                latencyMs = latencyMs,
                ewmaMs = latencyMs,
                statusCode = if (latencyMs >= 0L) 204 else 0,
                state = if (latencyMs >= 0L) "healthy" else "timeout",
                testedAtMs = testedAtMs,
            )
        }
    }

    override fun recordTrafficDelta(bucketHour: Long, outboundId: String, uploadBytes: Long, downloadBytes: Long) = synchronized(lock) {
        val k = bucketHour to outboundId
        val cur = trafficLedger[k]
        trafficLedger[k] = TrafficLedgerEntry(
            bucketHour = bucketHour,
            outboundId = outboundId,
            uploadBytes = ((cur?.uploadBytes ?: 0L) + uploadBytes).coerceAtLeast(0L),
            downloadBytes = ((cur?.downloadBytes ?: 0L) + downloadBytes).coerceAtLeast(0L),
        )
    }

    override fun queryTrafficLedger(sinceHour: Long): List<TrafficLedgerEntry> = synchronized(lock) {
        trafficLedger.values
            .filter { it.bucketHour >= sinceHour }
            .sortedWith(compareBy<TrafficLedgerEntry> { it.bucketHour }.thenBy { it.outboundId })
    }

    override fun getHostKv(key: String): String? = synchronized(lock) {
        ensureSchemaValid()
        hostKv[key]
    }

    override fun setHostKv(key: String, valueJson: String) = synchronized(lock) {
        ensureSchemaValid()
        hostKv[key] = valueJson
    }

    override fun deleteHostKv(key: String) = synchronized(lock) {
        hostKv.remove(key)
        Unit
    }

    override fun shrinkMemory() {
        shrinkCalls.incrementAndGet()
        touchDbFile0600()
    }

    override fun close() = Unit
}
