package org.nexus.android.bridge.workspace

import android.database.sqlite.SQLiteDatabase
import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.io.IOException
import java.nio.file.Files

/**
 * Snapshot of a legacy v1 SQLite database used both by production `onUpgrade(1 -> 2)`
 * and JVM unit tests verifying idempotent, revision-preserving v1 -> v2 migration.
 */
data class V1DatabaseSnapshot(
    val workspaceMeta: Map<String, String> = emptyMap(),
    val subscriptionPayloads: List<String> = emptyList(),
    val profilePayloads: List<Pair<String, String>> = emptyList(),
    val pinnedProfileIds: Set<String> = emptySet(),
    val routingProfilePayloads: List<String> = emptyList(),
    val nodeTelemetry: List<NodeTelemetryRecord> = emptyList(),
    val trafficLedger: List<TrafficLedgerEntry> = emptyList(),
    val hostKv: Map<String, String> = emptyMap(),
)

/**
 * Atomic SQLite `user_version 1 -> 2` migration helper:
 * 1. Runs `PRAGMA wal_checkpoint(TRUNCATE)` and atomically writes `nexus-client.db.v1.bak` (`0600`).
 * 2. Converts v1 rows via [WorkspaceUpgradeV1ToV2] without bumping `workspace.revision`.
 * 3. Hoists `auto_detect_interface`/`find_process` from active v1 routing profile to `host_kv`.
 * 4. Fails closed on `user_version > 2`.
 */
internal object NexusClientSqlMigration {
    fun backupFileFor(dbFile: File): File = File("${dbFile.path}.v1.bak")

    fun createV1BackupIfNeeded(dbFile: File?): File? {
        if (dbFile == null || !dbFile.isFile) return null
        if (runCatching { Files.isSymbolicLink(dbFile.toPath()) }.getOrDefault(false)) {
            throw SecurityException("Refusing symlink database file: ${dbFile.absolutePath}")
        }
        val backup = backupFileFor(dbFile)
        if (backup.exists()) return backup
        val parent = backup.parentFile ?: throw IOException("Missing parent directory for ${backup.path}")
        if (!parent.exists()) parent.mkdirs()
        SecretFileIO.restrictDir0700(parent)
        val tmp = File(parent, ".${backup.name}.${System.nanoTime()}.tmp")
        try {
            dbFile.inputStream().use { input ->
                tmp.outputStream().use { output -> input.copyTo(output) }
            }
            SecretFileIO.restrictFile0600(tmp)
            if (!tmp.renameTo(backup)) {
                throw IOException("Failed to install v1 backup: ${backup.name}")
            }
            SecretFileIO.restrictFile0600(backup)
            return backup
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    /**
     * Pre-open probe on Android: rejects `user_version > 2` fail-closed and creates a
     * WAL-checkpointed `0600` `.v1.bak` backup when `user_version == 1`.
     */
    fun prepareAndroidBackupBeforeUpgrade(dbFile: File) {
        if (!dbFile.isFile || dbFile.length() == 0L) return
        if (runCatching { Files.isSymbolicLink(dbFile.toPath()) }.getOrDefault(false)) {
            throw SecurityException("Refusing symlink database file: ${dbFile.absolutePath}")
        }
        val probe = SQLiteDatabase.openDatabase(dbFile.absolutePath, null, SQLiteDatabase.OPEN_READWRITE)
        var version = 0
        try {
            version = probe.version
            if (version > NexusClientSchema.SCHEMA_VERSION) {
                throw IllegalStateException(
                    "Unsupported Nexus client database schema version $version (expected <= ${NexusClientSchema.SCHEMA_VERSION}); refusing to downgrade",
                )
            }
            if (version == 1) {
                probe.rawQuery("PRAGMA wal_checkpoint(TRUNCATE)", null).use { it.moveToFirst() }
            }
        } finally {
            probe.close()
        }
        if (version == 1) {
            createV1BackupIfNeeded(dbFile)
        }
    }

    fun buildV1WorkspaceJson(snapshot: V1DatabaseSnapshot): Pair<JSONObject, String> {
        val meta = snapshot.workspaceMeta
        val revision = meta[NexusClientDatabase.META_SYNC_REVISION]?.trim()?.toLongOrNull()?.coerceAtLeast(1L) ?: 1L
        val updatedAtMs = meta[NexusClientDatabase.META_UPDATED_AT_MS]?.trim()?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        val activeRoutingId = meta["active_routing_id"]?.let { decodeJsonString(it) }.orEmpty()

        val root = JSONObject().apply {
            put("schema_version", 1)
            put("revision", revision)
            put("updated_at_ms", updatedAtMs)
            put("subscriptions", JSONArray().apply {
                snapshot.subscriptionPayloads.forEach { raw ->
                    runCatching { JSONObject(raw) }.getOrNull()?.let { put(it) }
                }
            })
            put("profiles", JSONArray().apply {
                snapshot.profilePayloads.forEach { (_, raw) ->
                    runCatching { JSONObject(raw) }.getOrNull()?.let { put(it) }
                }
            })
            put("routing_profiles", JSONArray().apply {
                snapshot.routingProfilePayloads.forEach { raw ->
                    runCatching { JSONObject(raw) }.getOrNull()?.let { obj ->
                        if (activeRoutingId.isNotEmpty() && obj.optString("id", "") == activeRoutingId) {
                            obj.put("is_active", true)
                        }
                        put(obj)
                    }
                }
            })
            meta[NexusClientDatabase.META_DNS]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { JSONObject(raw) }.getOrNull()?.let { put("dns", it) }
            }
            meta["rule_set_assets"]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { JSONArray(raw) }.getOrNull()?.let { put("rule_set_assets", it) }
            }
            meta["full_template"]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { JSONObject(raw) }.getOrNull()?.let { put("full_template", it) }
            }
        }
        val activeProfileId = snapshot.hostKv[NexusClientDatabase.KV_TELEMETRY_STATE]
            ?.let { runCatching { JSONObject(it).optString("active_profile_id", "") }.getOrNull() }
            .orEmpty()
        return root to activeProfileId
    }

    fun applyHoistedHostFlags(
        hostKv: Map<String, String>,
        autoDetectInterface: Boolean?,
        findProcess: Boolean?,
    ): String? {
        if (autoDetectInterface == null && findProcess == null) return null
        val existingRaw = hostKv[NexusClientDatabase.KV_ANDROID_HOST_CONFIG]
        val base = existingRaw?.let { runCatching { AndroidHostConfig.fromJson(it) }.getOrNull() } ?: AndroidHostConfig()
        val updated = base.copy(
            common = base.common.copy(
                autoDetectInterface = autoDetectInterface ?: base.common.autoDetectInterface,
                findProcess = findProcess ?: base.common.findProcess,
            ),
        )
        return updated.toJson(indentSpaces = 0, includeSecrets = false)
    }

    /**
     * Runs inside `SQLiteOpenHelper.onUpgrade(db, 1, 2)` transaction.
     */
    fun migrateAndroidSqliteV1ToV2(db: SQLiteDatabase) {
        val snapshot = readAndroidV1Snapshot(db)
        val hasAnyV1 = snapshot.workspaceMeta.isNotEmpty() ||
            snapshot.profilePayloads.isNotEmpty() ||
            snapshot.subscriptionPayloads.isNotEmpty() ||
            snapshot.routingProfilePayloads.isNotEmpty()

        val upgradeOut = if (hasAnyV1) {
            val (v1Json, activeProfileId) = buildV1WorkspaceJson(snapshot)
            WorkspaceUpgradeV1ToV2.upgradeV1Json(
                root = v1Json,
                activeProfileId = activeProfileId,
                pinnedProfileIds = snapshot.pinnedProfileIds,
            )
        } else {
            null
        }

        // Drop legacy v1 tables cleanly inside the atomic transaction, then install canonical v2 DDL.
        listOf(
            "DROP TABLE IF EXISTS profile_payloads",
            "DROP TABLE IF EXISTS profiles",
            "DROP TABLE IF EXISTS routing_profiles",
            "DROP TABLE IF EXISTS subscriptions",
            "DROP TABLE IF EXISTS node_telemetry",
            "DROP TABLE IF EXISTS traffic_ledger",
        ).forEach { db.execSQL(it) }

        NexusClientSchema.DDL_STATEMENTS.forEach { db.execSQL(it) }

        if (upgradeOut != null) {
            val doc = upgradeOut.document
            writeV2DocumentDirect(db, doc)
            applyHoistedHostFlags(
                hostKv = snapshot.hostKv,
                autoDetectInterface = upgradeOut.hostAutoDetectInterface,
                findProcess = upgradeOut.hostFindProcess,
            )?.let { patchedHostJson ->
                db.compileStatement("INSERT OR REPLACE INTO host_kv(key, value_json) VALUES(?, ?)").use { s ->
                    s.bindString(1, NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
                    s.bindString(2, patchedHostJson)
                    s.executeInsert()
                }
            }
        }
        // Re-insert preserved node_telemetry and traffic_ledger rows under `outbound_id`.
        if (snapshot.nodeTelemetry.isNotEmpty()) {
            db.compileStatement(
                "INSERT OR REPLACE INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at) VALUES(?, ?, ?, ?, ?, ?)",
            ).use { s ->
                for (r in snapshot.nodeTelemetry) {
                    s.clearBindings()
                    s.bindString(1, r.outboundId); s.bindLong(2, r.latencyMs); s.bindLong(3, r.ewmaMs)
                    s.bindLong(4, r.statusCode.toLong()); s.bindString(5, r.state); s.bindLong(6, r.testedAtMs)
                    s.executeInsert()
                }
            }
        }
        if (snapshot.trafficLedger.isNotEmpty()) {
            db.compileStatement(
                "INSERT OR REPLACE INTO traffic_ledger(bucket_hour, outbound_id, upload_bytes, download_bytes) VALUES(?, ?, ?, ?)",
            ).use { s ->
                for (e in snapshot.trafficLedger) {
                    s.clearBindings()
                    s.bindLong(1, e.bucketHour); s.bindString(2, e.outboundId)
                    s.bindLong(3, e.uploadBytes); s.bindLong(4, e.downloadBytes)
                    s.executeInsert()
                }
            }
        }
    }

    private fun tableExists(db: SQLiteDatabase, table: String): Boolean =
        db.rawQuery("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", arrayOf(table)).use { it.moveToFirst() }

    private fun readAndroidV1Snapshot(db: SQLiteDatabase): V1DatabaseSnapshot {
        val meta = if (tableExists(db, "workspace_meta")) {
            db.rawQuery("SELECT key, value_json FROM workspace_meta", null).use { c ->
                buildMap { while (c.moveToNext()) put(c.getString(0), c.getString(1)) }
            }
        } else emptyMap()

        val subs = if (tableExists(db, "subscriptions")) {
            db.rawQuery("SELECT payload_json FROM subscriptions ORDER BY sort_order ASC, id ASC", null).use { c ->
                buildList { while (c.moveToNext()) add(c.getString(0)) }
            }
        } else emptyList()

        val pinnedIds = hashSetOf<String>()
        val profiles = if (tableExists(db, "profiles") && tableExists(db, "profile_payloads")) {
            db.rawQuery(
                "SELECT p.id, p.pinned, pp.payload_json FROM profiles p INNER JOIN profile_payloads pp ON p.id = pp.profile_id ORDER BY p.sort_order ASC, p.id ASC",
                null,
            ).use { c ->
                buildList {
                    while (c.moveToNext()) {
                        val id = c.getString(0)
                        if (c.getInt(1) != 0) pinnedIds.add(id)
                        add(id to c.getString(2))
                    }
                }
            }
        } else emptyList()

        val routings = if (tableExists(db, "routing_profiles")) {
            db.rawQuery("SELECT payload_json FROM routing_profiles ORDER BY sort_order ASC, id ASC", null).use { c ->
                buildList { while (c.moveToNext()) add(c.getString(0)) }
            }
        } else emptyList()

        val telemetry = if (tableExists(db, "node_telemetry")) {
            db.rawQuery("SELECT profile_id, latency_ms, ewma_ms, status_code, state, tested_at FROM node_telemetry", null).use { c ->
                buildList {
                    while (c.moveToNext()) {
                        add(NodeTelemetryRecord(c.getString(0), c.getLong(1), c.getLong(2), c.getInt(3), c.getString(4), c.getLong(5)))
                    }
                }
            }
        } else emptyList()

        val ledger = if (tableExists(db, "traffic_ledger")) {
            db.rawQuery("SELECT bucket_hour, profile_id, upload_bytes, download_bytes FROM traffic_ledger", null).use { c ->
                buildList {
                    while (c.moveToNext()) add(TrafficLedgerEntry(c.getLong(0), c.getString(1), c.getLong(2), c.getLong(3)))
                }
            }
        } else emptyList()

        val hostKv = if (tableExists(db, "host_kv")) {
            db.rawQuery("SELECT key, value_json FROM host_kv", null).use { c ->
                buildMap { while (c.moveToNext()) put(c.getString(0), c.getString(1)) }
            }
        } else emptyMap()

        return V1DatabaseSnapshot(meta, subs, profiles, pinnedIds, routings, telemetry, ledger, hostKv)
    }

    private fun writeV2DocumentDirect(db: SQLiteDatabase, doc: WorkspaceDocument) {
        val now = doc.updatedAtMs
        db.compileStatement(
            "INSERT OR REPLACE INTO outbounds(id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, pinned, sort_order, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { os ->
            db.compileStatement("INSERT OR REPLACE INTO outbound_payloads(outbound_id, payload_json) VALUES(?, ?)").use { ps ->
                doc.outbounds.forEachIndexed { idx, ob ->
                    os.clearBindings()
                    os.bindString(1, ob.id); os.bindString(2, ob.tag); os.bindString(3, ob.name)
                    os.bindString(4, ob.subscriptionId); os.bindString(5, ob.kind.wire)
                    os.bindString(6, ob.node.protocol); os.bindString(7, ob.node.server)
                    os.bindLong(8, ob.node.port.toLong()); os.bindString(9, ob.detourTarget)
                    os.bindLong(10, if (ob.detourBroken) 1L else 0L); os.bindLong(11, if (ob.pinned) 1L else 0L)
                    os.bindLong(12, idx.toLong()); os.bindLong(13, now)
                    os.executeInsert()

                    ps.clearBindings()
                    ps.bindString(1, ob.id)
                    ps.bindString(2, WorkspaceJsonCodec.encodeOutbound(ob).toString())
                    ps.executeInsert()
                }
            }
        }
        db.compileStatement(
            "INSERT OR REPLACE INTO groups(id, tag, name, source_name, mode, subscription_id, selected_target, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { gs ->
            doc.groups.forEachIndexed { idx, g ->
                gs.clearBindings()
                gs.bindString(1, g.id); gs.bindString(2, g.tag); gs.bindString(3, g.name)
                gs.bindString(4, g.sourceName); gs.bindString(5, g.mode); gs.bindString(6, g.subscriptionId)
                gs.bindString(7, g.selectedTarget); gs.bindLong(8, idx.toLong())
                gs.bindString(9, WorkspaceJsonCodec.encodeGroup(g).toString()); gs.bindLong(10, now)
                gs.executeInsert()
            }
        }
        db.compileStatement(
            "INSERT OR REPLACE INTO subscriptions(id, name, kind, full_config_mode, default_detour_target, url, enabled, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { ss ->
            doc.subscriptions.forEachIndexed { idx, s ->
                ss.clearBindings()
                ss.bindString(1, s.id); ss.bindString(2, s.name); ss.bindString(3, s.kind.wire)
                ss.bindString(4, s.fullConfigMode.wire); ss.bindString(5, s.defaultDetourTarget)
                ss.bindString(6, s.url); ss.bindLong(7, if (s.enabled) 1L else 0L); ss.bindLong(8, idx.toLong())
                ss.bindString(9, WorkspaceJsonCodec.encodeSubscription(s).toString()); ss.bindLong(10, s.updatedAtMs)
                ss.executeInsert()
            }
        }
        db.compileStatement(
            "INSERT OR REPLACE INTO routing_schemes(id, name, source_subscription_id, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?)",
        ).use { rs ->
            doc.routingSchemes.forEachIndexed { idx, sc ->
                rs.clearBindings()
                rs.bindString(1, sc.id); rs.bindString(2, sc.name); rs.bindString(3, sc.sourceSubscriptionId)
                rs.bindLong(4, idx.toLong()); rs.bindString(5, WorkspaceJsonCodec.encodeRoutingScheme(sc).toString())
                rs.bindLong(6, now)
                rs.executeInsert()
            }
        }
        db.compileStatement(
            "INSERT OR REPLACE INTO raw_configs(id, name, subscription_id, untrusted, override_dns, kdl, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
        ).use { rcs ->
            doc.rawConfigs.forEach { rc ->
                rcs.clearBindings()
                rcs.bindString(1, rc.id); rcs.bindString(2, rc.name); rcs.bindString(3, rc.subscriptionId)
                rcs.bindLong(4, if (rc.untrusted) 1L else 0L); rcs.bindLong(5, if (rc.overrideDns) 1L else 0L)
                rcs.bindString(6, rc.kdl); rcs.bindLong(7, now)
                rcs.executeInsert()
            }
        }
        db.execSQL("DELETE FROM workspace_meta")
        val metaEntries = NexusClientDatabase.buildMetaEntries(doc)
        db.compileStatement("INSERT OR REPLACE INTO workspace_meta(key, value_json) VALUES(?, ?)").use { ms ->
            metaEntries.forEach { (k, v) ->
                ms.clearBindings(); ms.bindString(1, k); ms.bindString(2, v); ms.executeInsert()
            }
        }
    }

    private fun decodeJsonString(raw: String): String {
        val t = raw.trim()
        if (t.startsWith("\"") && t.endsWith("\"")) {
            return runCatching { JSONArray("[$t]").getString(0) }.getOrDefault(t.removeSurrounding("\""))
        }
        return t
    }
}
