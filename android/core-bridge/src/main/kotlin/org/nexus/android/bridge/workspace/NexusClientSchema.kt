package org.nexus.android.bridge.workspace

import java.io.File

/**
 * Typed SQLite client database schema errors (subclasses of [IllegalStateException] for compatibility)
 * caught cleanly at app startup to surface a diagnostic banner and block workspace mutations.
 */
open class ClientDatabaseSchemaException(message: String) : IllegalStateException(message)

class UnsupportedDatabaseVersionException(
    val actualVersion: Int,
    val expectedVersion: Int = NexusClientSchema.SCHEMA_VERSION,
    message: String = "Unsupported Nexus client database schema version $actualVersion (expected $expectedVersion)",
) : ClientDatabaseSchemaException(message)

class CorruptDatabaseSchemaException(
    message: String,
) : ClientDatabaseSchemaException(message)

/**
 * Shared cross-platform SQLite 3 (WAL) Schema v2 constants (`PRAGMA user_version = 2`),
 * matching Core / Desktop / Apple Workspace v2 relational tables identically.
 */
object NexusClientSchema {
    const val SCHEMA_VERSION = 2
    const val DEFAULT_DB_NAME = "nexus-client.db"

    val REQUIRED_V2_COLUMNS: Map<String, Set<String>> = linkedMapOf(
        "subscriptions" to setOf(
            "id", "name", "kind", "full_config_mode", "default_detour_target",
            "url", "enabled", "sort_order", "payload_json", "updated_at",
        ),
        "outbounds" to setOf(
            "id", "tag", "name", "subscription_id", "kind", "protocol", "server",
            "port", "detour_target", "detour_broken", "pinned", "sort_order", "updated_at",
        ),
        "outbound_payloads" to setOf("outbound_id", "payload_json"),
        "groups" to setOf(
            "id", "tag", "name", "source_name", "mode", "subscription_id",
            "selected_target", "sort_order", "payload_json", "updated_at",
        ),
        "routing_schemes" to setOf(
            "id", "name", "source_subscription_id", "sort_order", "payload_json", "updated_at",
        ),
        "raw_configs" to setOf(
            "id", "name", "subscription_id", "untrusted", "override_dns", "kdl", "updated_at",
        ),
        "workspace_meta" to setOf("key", "value_json"),
        "node_telemetry" to setOf(
            "outbound_id", "latency_ms", "ewma_ms", "status_code", "state", "tested_at",
        ),
        "traffic_ledger" to setOf("bucket_hour", "outbound_id", "upload_bytes", "download_bytes"),
        "host_kv" to setOf("key", "value_json"),
    )

    val REQUIRED_V2_TABLES: Set<String> = REQUIRED_V2_COLUMNS.keys

    fun verifyFreshUserVersionZero(existingObjects: Collection<String>) {
        val unexpected = existingObjects.filterNot { name ->
            name.startsWith("sqlite_", ignoreCase = true) || name.equals("android_metadata", ignoreCase = true)
        }
        if (unexpected.isNotEmpty()) {
            throw CorruptDatabaseSchemaException(
                "Corrupt or unversioned client database: user_version=0 with existing schema objects (${unexpected.joinToString(",")})",
            )
        }
    }

    fun verifyRequiredTables(existingTables: Set<String>) {
        val missing = REQUIRED_V2_TABLES.filterNot { it in existingTables }
        if (missing.isNotEmpty()) {
            throw CorruptDatabaseSchemaException(
                "Corrupt client database v2 schema: missing table(s) ${missing.sorted().joinToString(",")}",
            )
        }
    }

    fun verifyRequiredColumns(tableColumns: Map<String, Set<String>>) {
        for ((table, requiredCols) in REQUIRED_V2_COLUMNS) {
            val actual = tableColumns[table]?.mapTo(hashSetOf()) { it.lowercase() }
                ?: throw CorruptDatabaseSchemaException("Corrupt client database v2 schema: missing table '$table'")
            val missing = requiredCols.filterNot { it in actual }
            if (missing.isNotEmpty()) {
                throw CorruptDatabaseSchemaException(
                    "Corrupt client database v2 schema: table '$table' missing column(s) ${missing.sorted().joinToString(",")}",
                )
            }
        }
    }

    val PRAGMA_STATEMENTS: List<String> = listOf(
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=NORMAL",
        "PRAGMA foreign_keys=ON",
        "PRAGMA busy_timeout=5000",
        "PRAGMA temp_store=MEMORY",
        "PRAGMA mmap_size=0",
        "PRAGMA cache_size=-2000",
    )

    val DDL_STATEMENTS: List<String> = listOf(
        """
        CREATE TABLE IF NOT EXISTS outbounds (
            id TEXT PRIMARY KEY,
            tag TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            subscription_id TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL,
            protocol TEXT NOT NULL DEFAULT '',
            server TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            detour_target TEXT NOT NULL DEFAULT '',
            detour_broken INTEGER NOT NULL DEFAULT 0,
            pinned INTEGER NOT NULL DEFAULT 0,
            sort_order INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        "CREATE INDEX IF NOT EXISTS idx_outbounds_sub_order ON outbounds(subscription_id, sort_order)",
        "CREATE INDEX IF NOT EXISTS idx_outbounds_protocol ON outbounds(protocol)",
        "CREATE INDEX IF NOT EXISTS idx_outbounds_pinned ON outbounds(pinned)",
        """
        CREATE TABLE IF NOT EXISTS outbound_payloads (
            outbound_id TEXT PRIMARY KEY REFERENCES outbounds(id) ON DELETE CASCADE,
            payload_json TEXT NOT NULL
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS groups (
            id TEXT PRIMARY KEY,
            tag TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            source_name TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL DEFAULT 'selector',
            subscription_id TEXT NOT NULL DEFAULT '',
            selected_target TEXT NOT NULL DEFAULT '',
            sort_order INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        "CREATE INDEX IF NOT EXISTS idx_groups_sub_order ON groups(subscription_id, sort_order)",
        """
        CREATE TABLE IF NOT EXISTS subscriptions (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'node_list',
            full_config_mode TEXT NOT NULL DEFAULT 'imported_graph',
            default_detour_target TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            sort_order INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS routing_schemes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_subscription_id TEXT NOT NULL DEFAULT '',
            sort_order INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS raw_configs (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            subscription_id TEXT NOT NULL DEFAULT '',
            untrusted INTEGER NOT NULL DEFAULT 0,
            override_dns INTEGER NOT NULL DEFAULT 0,
            kdl TEXT NOT NULL,
            updated_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS workspace_meta (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS node_telemetry (
            outbound_id TEXT PRIMARY KEY,
            latency_ms INTEGER NOT NULL DEFAULT -1,
            ewma_ms INTEGER NOT NULL DEFAULT -1,
            status_code INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL DEFAULT '',
            tested_at INTEGER NOT NULL DEFAULT 0
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS traffic_ledger (
            bucket_hour INTEGER NOT NULL,
            outbound_id TEXT NOT NULL,
            upload_bytes INTEGER NOT NULL DEFAULT 0,
            download_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (bucket_hour, outbound_id)
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS host_kv (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL
        )
        """.trimIndent(),
    )

    val SHRINK_STATEMENTS: List<String> = listOf(
        "PRAGMA shrink_memory",
        "PRAGMA wal_checkpoint(PASSIVE)",
    )
}

internal data class OutboundIndexRow(
    val id: String,
    val tag: String,
    val name: String,
    val subscriptionId: String,
    val kind: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val detourTarget: String,
    val detourBroken: Boolean,
    val pinned: Boolean,
    val sortOrder: Int,
    val updatedAt: Long,
)

internal data class GroupRow(
    val id: String,
    val tag: String,
    val name: String,
    val sourceName: String,
    val mode: String,
    val subscriptionId: String,
    val selectedTarget: String,
    val sortOrder: Int,
    val payloadJson: String,
    val updatedAt: Long,
)

internal data class SubscriptionRow(
    val id: String,
    val name: String,
    val kind: String,
    val fullConfigMode: String,
    val defaultDetourTarget: String,
    val url: String,
    val enabled: Boolean,
    val sortOrder: Int,
    val payloadJson: String,
    val updatedAt: Long,
)

internal data class RoutingSchemeRow(
    val id: String,
    val name: String,
    val sourceSubscriptionId: String,
    val sortOrder: Int,
    val payloadJson: String,
    val updatedAt: Long,
)

internal data class RawConfigRow(
    val id: String,
    val name: String,
    val subscriptionId: String,
    val untrusted: Boolean,
    val overrideDns: Boolean,
    val kdl: String,
    val updatedAt: Long,
)

data class OutboundSummary(
    val id: String,
    val tag: String,
    val name: String,
    val subscriptionId: String,
    val kind: OutboundKind,
    val protocol: String,
    val server: String,
    val port: Int,
    val detourTarget: String,
    val detourBroken: Boolean,
    val pinned: Boolean,
    val sortOrder: Int,
    val updatedAtMs: Long,
)

data class NodeTelemetryRecord(
    val outboundId: String,
    val latencyMs: Long = -1L,
    val ewmaMs: Long = -1L,
    val statusCode: Int = 0,
    val state: String = "",
    val testedAtMs: Long = 0L,
)

data class TrafficLedgerEntry(
    val bucketHour: Long,
    val outboundId: String,
    val uploadBytes: Long,
    val downloadBytes: Long,
)

internal interface SqlExecutor : AutoCloseable {
    val dbFile: File?
    fun <T> inTransaction(block: () -> T): T
    fun <T> inReadTransaction(block: () -> T): T
    fun hasWorkspaceData(): Boolean
    fun listOutboundsSummaries(): List<OutboundSummary>
    fun listOutboundsWithPayloads(): List<Pair<OutboundIndexRow, String>>
    fun replaceOutbounds(indexRows: List<OutboundIndexRow>, payloads: Map<String, String>)
    fun setOutboundPinned(outboundId: String, pinned: Boolean)
    fun listGroups(): List<GroupRow>
    fun replaceGroups(rows: List<GroupRow>)
    fun updateGroupSelectedTarget(groupId: String, selectedTarget: String, payloadJson: String, updatedAt: Long)
    fun listSubscriptions(): List<SubscriptionRow>
    fun replaceSubscriptions(rows: List<SubscriptionRow>)
    fun listRoutingSchemes(): List<RoutingSchemeRow>
    fun replaceRoutingSchemes(rows: List<RoutingSchemeRow>)
    fun listRawConfigs(): List<RawConfigRow>
    fun replaceRawConfigs(rows: List<RawConfigRow>)
    fun getWorkspaceMeta(): Map<String, String>
    fun replaceWorkspaceMeta(entries: Map<String, String>)
    fun listNodeTelemetry(): List<NodeTelemetryRecord>
    fun replaceNodeTelemetry(rows: List<NodeTelemetryRecord>)
    fun upsertNodeTelemetry(row: NodeTelemetryRecord)
    fun updateNodeLatency(outboundId: String, latencyMs: Long, testedAtMs: Long)
    fun recordTrafficDelta(bucketHour: Long, outboundId: String, uploadBytes: Long, downloadBytes: Long)
    fun queryTrafficLedger(sinceHour: Long): List<TrafficLedgerEntry>
    fun getHostKv(key: String): String?
    fun setHostKv(key: String, valueJson: String)
    fun deleteHostKv(key: String)
    fun shrinkMemory()
}
