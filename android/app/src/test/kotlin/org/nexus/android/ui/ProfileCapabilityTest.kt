package org.nexus.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.WorkspaceOutbound

class ProfileCapabilityTest {

    @Test
    fun allThirteenNexusProtocolsRegisteredAndBadged() {
        assertEquals(13, ALL_NEXUS_PROTOCOLS.size)
        val keys = ALL_NEXUS_PROTOCOLS.map { it.first }.toSet()
        assertTrue(keys.containsAll(setOf("vless", "trojan", "hysteria2", "tuic", "wireguard", "masque", "shadowsocks", "anytls", "naive", "snell", "ssh", "socks5", "http-connect")))

        val wg = WorkspaceOutbound(id = "wg-1", name = "Tokyo WG", node = NodeConfig(protocol = "wireguard", server = "jp.example.com", port = 51820))
        val hy2 = WorkspaceOutbound(id = "hy2-1", name = "SG HY2", node = NodeConfig(protocol = "hysteria2", server = "sg.example.com", port = 443))
        assertEquals("WG", shortOutboundBadge(wg))
        assertEquals("HY2", shortOutboundBadge(hy2))
    }

    @Test
    fun subscriptionFilterAndSortWorkAcrossManualAndSubscriptionsWithPinPriority() {
        val items = listOf(
            WorkspaceOutbound(id = "p1", name = "Beta VLESS", subscriptionId = "sub-a", node = NodeConfig(protocol = "vless", server = "b.example.com", port = 443), sortOrder = 0),
            WorkspaceOutbound(id = "p2", name = "Alpha WireGuard", subscriptionId = "", node = NodeConfig(protocol = "wireguard", server = "a.example.com", port = 51820), sortOrder = 1),
            WorkspaceOutbound(id = "p3", name = "Gamma Trojan", subscriptionId = "sub-a", node = NodeConfig(protocol = "trojan", server = "c.example.com", port = 443), pinned = true, sortOrder = 2),
        )
        val known = setOf("sub-a")
        assertEquals(3, filterAndSortOutbounds(items, "all", known, "", "default").size)
        assertEquals(listOf("p2"), filterAndSortOutbounds(items, "manual", known, "", "default").map { it.id })
        assertEquals(listOf("p3", "p1"), filterAndSortOutbounds(items, "sub-a", known, "", "default").map { it.id })
        assertEquals(listOf("p3", "p2", "p1"), filterAndSortOutbounds(items, "all", known, "", "name").map { it.id })
        assertEquals(listOf("p2"), filterAndSortOutbounds(items, "all", known, "51820", "default").map { it.id })
    }

    @Test
    fun hostsPairsRoundTripCleanly() {
        val raw = "router.local=192.168.1.1, nas.lan = 10.0.0.2, invalid"
        val parsed = parseHostsPairs(raw)
        assertEquals(mapOf("router.local" to "192.168.1.1", "nas.lan" to "10.0.0.2"), parsed)
        assertEquals(parsed, parseHostsPairs(formatHostsPairs(parsed)))
    }
}
