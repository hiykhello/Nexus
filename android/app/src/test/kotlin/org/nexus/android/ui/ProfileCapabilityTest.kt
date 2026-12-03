package org.nexus.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.WorkspaceOutbound

class ProfileCapabilityTest {

    @Test
    fun allModernProtocolsAndL3EndpointsRegisteredAndBadged() {
        assertEquals(19, ALL_NEXUS_PROTOCOLS.size)
        val keys = ALL_NEXUS_PROTOCOLS.map { it.first }.toSet()
        assertTrue(
            keys.containsAll(
                setOf(
                    "vless", "trojan", "anytls", "shadowsocks", "hysteria2", "tuic", "naive",
                    "snell", "shadowtls", "ssh", "socks5", "http-connect", "tor",
                    "wireguard", "tailscale", "openvpn-client", "openconnect", "masque-client", "masque",
                ),
            ),
        )

        val wg = WorkspaceOutbound(id = "wg-1", name = "Tokyo WG", node = NodeConfig(protocol = "wireguard", server = "jp.example.com", port = 51820))
        val hy2 = WorkspaceOutbound(id = "hy2-1", name = "SG HY2", node = NodeConfig(protocol = "hysteria2", server = "sg.example.com", port = 443))
        val sn6 = WorkspaceOutbound(
            id = "sn6-1",
            name = "JP Snell6",
            node = NodeConfig(
                protocol = "snell",
                server = "sn6.example.com",
                port = 6160,
                extra = org.nexus.android.bridge.workspace.NodeExtraConfig(snellVersion = 6, snellMode = "unshaped"),
            ),
        )
        val ts = WorkspaceOutbound(id = "ts-1", name = "Corp TS", node = NodeConfig(protocol = "tailscale"))
        val ovpn = WorkspaceOutbound(id = "ovpn-1", name = "EU OVPN", node = NodeConfig(protocol = "openvpn-client", server = "vpn.example.com", port = 1194))
        val oc = WorkspaceOutbound(id = "oc-1", name = "Office OC", node = NodeConfig(protocol = "openconnect", server = "oc.example.com", port = 443))
        val stls = WorkspaceOutbound(id = "stls-1", name = "US STLS", node = NodeConfig(protocol = "shadowtls", server = "st.example.com", port = 443))
        val tor = WorkspaceOutbound(id = "tor-1", name = "Tor", node = NodeConfig(protocol = "tor", server = "127.0.0.1", port = 9050))

        assertEquals("WG", shortOutboundBadge(wg))
        assertEquals("HY2", shortOutboundBadge(hy2))
        assertEquals("SNELL6", shortOutboundBadge(sn6))
        assertEquals("TS", shortOutboundBadge(ts))
        assertEquals("OVPN", shortOutboundBadge(ovpn))
        assertEquals("OC", shortOutboundBadge(oc))
        assertEquals("STLS", shortOutboundBadge(stls))
        assertEquals("TOR", shortOutboundBadge(tor))
        assertTrue(formatNodeTransportSummary(sn6.node).contains("unshaped"))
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
