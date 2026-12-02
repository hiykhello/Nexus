package org.nexus.android.bridge.workspace

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class ProfileReplacementTest {
    private fun subOutbound(
        id: String,
        name: String,
        host: String,
        port: Int = 443,
        password: String = "pw-1",
        transport: String = "",
        subId: String = "sub1",
    ) = WorkspaceOutbound(
        id = id,
        name = name,
        subscriptionId = subId,
        kind = OutboundKind.PROTOCOL,
        node = NodeConfig(
            protocol = "vless",
            server = host,
            port = port,
            password = password,
            tls = NodeTlsConfig(sni = host),
            transport = NodeTransportConfig(type = transport, path = "/ws"),
        ),
    )

    @Test
    fun fiveTierMatchingPreservesIdsManualNodesAndFlagsBrokenDetours() {
        val manualNode = subOutbound("manual-1", "MyManual", "manual.example.com", subId = "")
        val chainedNode = subOutbound("chain-leaf", "KeepFailClosed", "leaf.example.com", subId = "")
            .copy(detourTarget = "old-removed")
        val workspace = WorkspaceDocument(
            outbounds = listOf(
                manualNode,
                chainedNode,
                subOutbound("old-t1", "HK-01", "hk1.example.com"), // Tier 1 exact
                subOutbound("old-t2", "SG-OldName", "sg1.example.com"), // Tier 2 renamed
                subOutbound("old-t3", "JP-01", "jp1.example.com", password = "old-secret"), // Tier 3 rotated secret
                subOutbound("old-t4", "US-Old", "us1.example.com", password = "old-pw", transport = "ws"), // Tier 4 unique endpoint
                subOutbound("old-t5", "DE-Edge", "de-old.example.com", password = "pw-x"), // Tier 5 host migrated
                subOutbound("old-removed", "Gone-Node", "gone.example.com"), // removed
            ),
        )

        val incoming = listOf(
            subOutbound("new-1", "HK-01", "hk1.example.com"),
            subOutbound("new-2", "SG-Renamed", "sg1.example.com"),
            subOutbound("new-3", "JP-01", "jp1.example.com", password = "rotated-secret"),
            subOutbound("new-4", "US-NewName", "us1.example.com", password = "new-pw", transport = "grpc"),
            subOutbound("new-5", "DE-Edge", "de-new.example.com", password = "pw-y"),
            subOutbound("new-6", "Brand-New", "fresh.example.com"),
        )

        val res = ProfileReplacement.replaceSubscriptionOutbounds(
            workspace = workspace,
            subscriptionId = "sub1",
            incomingOutbounds = incoming,
        )

        assertFalse(res.abortedEmpty)
        assertEquals(5, res.matchedCount)
        assertEquals(1, res.addedCount)
        assertEquals(listOf("old-removed"), res.removedIds)

        val ids = res.workspace.outbounds.map { it.id }.toSet()
        assertTrue(setOf("manual-1", "chain-leaf", "old-t1", "old-t2", "old-t3", "old-t4", "old-t5").all { it in ids })
        val survivingLeaf = res.workspace.outbounds.first { it.id == "chain-leaf" }
        assertEquals("old-removed", survivingLeaf.detourTarget)
        assertTrue("Broken detour target must be flagged fail-closed", survivingLeaf.detourBroken)
        assertTrue(res.brokenDetourIds.any { it.contains("chain-leaf->old-removed") })
    }

    @Test
    fun emptyIncomingAbortsFailClosedWithoutWipingExistingNodes() {
        val ws = WorkspaceDocument(outbounds = listOf(subOutbound("n1", "HK-01", "hk.example.com")))
        val res = ProfileReplacement.replaceSubscriptionOutbounds(ws, "sub1", emptyList())
        assertTrue(res.abortedEmpty)
        assertEquals(1, res.workspace.outbounds.size)
    }

    @Test
    fun multiPassTierOrderingPreventsEarlyWeakMatchStealingLaterExactMatch() {
        val existing = subOutbound("orig-hk", "HK-01", "hk1.example.com", password = "pw-1", transport = "ws")
        val ws = WorkspaceDocument(outbounds = listOf(existing))
        val incoming = listOf(
            subOutbound("weak-first", "HK-Alt", "hk1.example.com", password = "pw-other", transport = "grpc"),
            subOutbound("exact-second", "HK-01", "hk1.example.com", password = "pw-1", transport = "ws"),
        )
        val res = ProfileReplacement.replaceSubscriptionOutbounds(ws, "sub1", incoming)
        assertEquals(1, res.matchedCount)
        assertEquals(1, res.addedCount)
        val exact = res.workspace.outbounds.first { it.name == "HK-01" }
        val alt = res.workspace.outbounds.first { it.name == "HK-Alt" }
        assertEquals("orig-hk", exact.id)
        assertTrue(alt.id != "orig-hk")
    }

    @Test
    fun regexFilterAppliesIncludeExcludeAndIgnoresMalformedPatterns() {
        val nodes = listOf(
            subOutbound("1", "HK-01", "hk.example.com"),
            subOutbound("2", "SG-02", "sg.example.com"),
            subOutbound("3", "HK-Expired", "hk2.example.com"),
        )
        val filtered = ProfileReplacement.filterOutboundsByRegex(nodes, includeRegex = "^HK-", excludeRegex = "Expired")
        assertEquals(listOf("1"), filtered.map { it.id })

        val safe = ProfileReplacement.filterOutboundsByRegex(nodes, includeRegex = "[unclosed", excludeRegex = "*bad")
        assertEquals(3, safe.size)
    }

    @Test
    fun prevGenSafeOrphanSecretGcRetainsActiveAndPreviousGenerationFiles() {
        val dir = Files.createTempDirectory("nexus-sec-gc2").toFile()
        try {
            val active = File(dir, "keep-cur.secret").apply { writeText("a") }
            val previous = File(dir, "keep-prev.secret").apply { writeText("p") }
            val orphanSecret = File(dir, "stale.secret").apply { writeText("b") }
            val orphanPem = File(dir, "stale-ca.pem").apply { writeText("c") }
            val orphanEch = File(dir, "stale.ech").apply { writeText("d") }
            val nonSecret = File(dir, "readme.txt").apply { writeText("e") }

            val skipped = ProfileReplacement.gcOrphanSecretFiles(dir, listOf(active.absolutePath), listOf(previous.absolutePath), composeOk = false)
            assertTrue(skipped.isEmpty())
            assertTrue(orphanSecret.isFile && orphanPem.isFile && orphanEch.isFile)

            val deleted = ProfileReplacement.gcOrphanSecretFiles(dir, listOf(active.absolutePath), listOf(previous.absolutePath), composeOk = true)
            assertEquals(setOf(orphanSecret, orphanPem, orphanEch), deleted.toSet())
            assertTrue(active.isFile)
            assertTrue(previous.isFile)
            assertFalse(orphanSecret.exists() || orphanPem.exists() || orphanEch.exists())
            assertTrue(nonSecret.isFile)
        } finally {
            dir.deleteRecursively()
        }
    }
}
