package org.nexus.android.bridge.workspace

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class WorkspaceUpgradeV1ToV2Test {
    @Test
    fun atomicSqliteV1ToV2MigrationPreservesRevisionClonesSharedChainHopsAndHoistsHostFlags() {
        val dir = Files.createTempDirectory("nexus-v1-v2-mig").toFile()
        try {
            val dbFile = File(dir, NexusClientSchema.DEFAULT_DB_NAME).apply {
                writeText("mock-v1-sqlite-bytes", Charsets.UTF_8)
            }
            val snapshot = V1DatabaseSnapshot(
                workspaceMeta = mapOf(
                    NexusClientDatabase.META_SYNC_REVISION to "42",
                    NexusClientDatabase.META_UPDATED_AT_MS to "1750000123456",
                    "active_routing_id" to "\"custom-split\"",
                    NexusClientDatabase.META_DNS to """{"mode":"simple","simple":{"bootstrap_dns":"223.5.5.5","fake_ip_enabled":true,"parallel_query":true,"fake_ip_global":true}}""",
                    "rule_set_assets" to """[{"tag":"cn","source_type":"local","format":"nxmm","path":"cn.nxmm"}]""",
                    "full_template" to """{"enabled":true,"template_kdl":"schema-version 1\nrole \"client\"\n"}""",
                ),
                subscriptionPayloads = listOf(
                    """{"id":"sub-1","remarks":"MainSub","url":"https://sub.example.com/feed","prev_profile_id":"n-entry","next_profile_id":"n-exit"}""",
                ),
                profilePayloads = listOf(
                    "n-entry" to """{"id":"n-entry","remarks":"Entry-HK","kind":"node","node":{"protocol":"vless","server":"entry.example.com","port":443}}""",
                    "n-mid" to """{"id":"n-mid","remarks":"Mid-SG","subscription_id":"sub-1","is_from_sub":true,"kind":"node","node":{"protocol":"trojan","server":"mid.example.com","port":443}}""",
                    "n-exit" to """{"id":"n-exit","remarks":"Exit-US","kind":"node","node":{"protocol":"wireguard","server":"exit.example.com","port":51820}}""",
                    "n-end2" to """{"id":"n-end2","remarks":"End-JP","kind":"node","node":{"protocol":"hysteria2","server":"jp.example.com","port":443}}""",
                    "ch-a" to """{"id":"ch-a","remarks":"Chain-A","kind":"proxy_chain","proxy_chain":{"hop_ids":["n-entry","n-exit"]}}""",
                    "ch-b" to """{"id":"ch-b","remarks":"Chain-B","kind":"proxy_chain","proxy_chain":{"hop_ids":["n-entry","n-end2"]}}""",
                    "grp-1" to """{"id":"grp-1","remarks":"Auto-Group","kind":"policy_group","policy_group":{"strategy":"url-test","member_ids":["n-entry","ch-a"],"dynamic_sub_id":"sub-1","include_regex":"HK|SG"}}""",
                    "fk-1" to """{"id":"fk-1","remarks":"Legacy-Full","kind":"full_custom_kdl","full_custom_kdl":"schema-version 1\nrole \"client\"\n"}""",
                ),
                pinnedProfileIds = setOf("n-entry"),
                routingProfilePayloads = listOf(
                    """{"id":"global","name":"Global","default_outbound":"proxy","rules":[]}""",
                    """{"id":"direct","name":"Direct","default_outbound":"direct","rules":[]}""",
                    """{"id":"custom-split","name":"Custom Split","is_active":true,"domain_strategy":"ip-if-non-match","default_outbound":"proxy","auto_detect_interface":true,"find_process":true,"rules":[{"id":"r1","enabled":true,"scope":"both","target_type":"profile_id","target_profile_id":"ch-a","domains":["domain:openai.com"]}]}""",
                ),
                nodeTelemetry = listOf(
                    NodeTelemetryRecord(outboundId = "n-entry", latencyMs = 33L, ewmaMs = 35L, statusCode = 204, state = "healthy", testedAtMs = 999L),
                ),
                trafficLedger = listOf(
                    TrafficLedgerEntry(bucketHour = 500L, outboundId = "n-entry", uploadBytes = 100L, downloadBytes = 200L),
                ),
                hostKv = mapOf(
                    NexusClientDatabase.KV_ANDROID_HOST_CONFIG to """{"auto_detect_interface":false,"find_process":false}""",
                    NexusClientDatabase.KV_TELEMETRY_STATE to """{"active_profile_id":"ch-a","outbound_mode":"rule"}""",
                ),
            )

            // Pre-upgrade 0600 atomic .v1.bak backup helper
            val backup = NexusClientSqlMigration.createV1BackupIfNeeded(dbFile)
            assertNotNull(backup)
            assertTrue(backup!!.isFile)
            assertEquals("nexus-client.db.v1.bak", backup.name)
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(backup.toPath()))
            assertEquals("mock-v1-sqlite-bytes", backup.readText(Charsets.UTF_8))

            // Perform in-memory v1 -> v2 SQLite migration
            val (db, upgradeOut) = NexusClientDatabase.inMemoryMigratedFromV1(snapshot, dbFile)
            assertEquals(42L, upgradeOut.document.revision)
            val ws = db.loadWorkspace()
            assertNotNull(ws)
            ws!!

            // 1. Revision MUST NOT be bumped
            assertEquals(2, ws.schemaVersion)
            assertEquals(42L, ws.revision)

            // 2. Collision-free immutable tags follow "ob_<slug>_<sha8>" and "grp_<slug>_<sha8>"
            val entryOb = ws.outbounds.first { it.id == "n-entry" }
            assertEquals(WorkspaceTags.makeCollisionFreeTag("ob_", "n-entry"), entryOb.tag)
            assertTrue(entryOb.pinned)

            // 3. Shared proxy_chain hops cloned into dedicated leaf outbounds keeping chain ID on leaf
            val chainA = ws.outbounds.firstOrNull { it.id == "ch-a" }
            val chainB = ws.outbounds.firstOrNull { it.id == "ch-b" }
            assertNotNull("Chain-A leaf must keep id=ch-a", chainA)
            assertNotNull("Chain-B leaf must keep id=ch-b", chainB)
            assertTrue(chainA!!.detourTarget.isNotBlank())
            assertTrue(chainB!!.detourTarget.isNotBlank())
            assertFalse("Shared hop must be cloned into separate intermediate nodes", chainA.detourTarget == chainB.detourTarget && chainA.detourTarget != "n-entry")

            // 4. prev_profile_id -> defaultDetourTarget; next_profile_id -> chained exit outbound preserving sub node id
            val sub = ws.subscriptions.first { it.id == "sub-1" }
            assertEquals("n-entry", sub.defaultDetourTarget)
            val subNode = ws.outbounds.first { it.id == "n-mid" }
            assertTrue("next_profile_id must produce chained outbound preserving p.id", subNode.detourTarget.isNotBlank())

            // 5. full_custom_kdl + full_template -> raw_configs
            assertTrue(ws.rawConfigs.any { it.id == "fk-1" })
            assertTrue(ws.rawConfigs.any { it.kdl.contains("schema-version 1") && it.id != "fk-1" })

            // 6. Canonical grp_proxy created with tag="proxy", filters=[*], and seeded selectedTarget
            val canonical = ws.groups.firstOrNull { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
            assertNotNull(canonical)
            assertEquals("proxy", canonical!!.tag)
            assertEquals("Proxy", canonical.name)
            assertEquals("ch-a", canonical.selectedTarget)
            assertTrue(canonical.filters.any { it.subscriptionId == "*" })

            // 7. routing_profiles -> routing_schemes: drops unmodified global/direct presets, preserves custom scheme
            assertEquals(1, ws.routingSchemes.size)
            val scheme = ws.routingSchemes.first()
            assertEquals("custom-split", scheme.id)
            assertEquals("custom-split", ws.activeRoutingSchemeId)
            assertEquals("ch-a", scheme.rules.first().target)

            // 8. Hoisted auto_detect_interface / find_process written into host_kv
            val hoistedHostRaw = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
            assertNotNull(hoistedHostRaw)
            val hoistedHost = AndroidHostConfig.fromJson(hoistedHostRaw!!)
            assertTrue(hoistedHost.common.autoDetectInterface)
            assertTrue(hoistedHost.common.findProcess)

            // 9. node_telemetry & traffic_ledger preserved across profile_id -> outbound_id rename
            val tel = db.listNodeTelemetry().first { it.outboundId == "n-entry" }
            assertEquals(33L, tel.latencyMs)
            assertEquals(200L, db.queryTrafficLedger(0L).first { it.outboundId == "n-entry" }.downloadBytes)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun activeFullCustomKdlActivatesRawConfigModeOnUpgrade() {
        val snapshot = V1DatabaseSnapshot(
            workspaceMeta = mapOf(NexusClientDatabase.META_SYNC_REVISION to "5"),
            profilePayloads = listOf(
                "fk-active" to """{"id":"fk-active","remarks":"Corp-KDL","kind":"full_custom_kdl","full_custom_kdl":"schema-version 1\nrole \"client\"\n"}""",
            ),
            hostKv = mapOf(
                NexusClientDatabase.KV_TELEMETRY_STATE to """{"active_profile_id":"fk-active"}""",
            ),
        )
        val (db, _) = NexusClientDatabase.inMemoryMigratedFromV1(snapshot)
        val ws = db.loadWorkspace()!!
        assertEquals(5L, ws.revision)
        assertEquals(WorkspaceDocument.rawConfigMode("fk-active"), ws.activeConfigMode)
        assertTrue(ws.isRawConfigActive)
        assertEquals("Corp-KDL", ws.activeRawConfig()?.displayName)
    }
}
