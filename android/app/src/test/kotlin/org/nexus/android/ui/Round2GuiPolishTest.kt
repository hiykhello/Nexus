package org.nexus.android.ui

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.ipc.LiveRuleSnapshot
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.ui.theme.ObsidianDarkColorScheme
import org.nexus.android.ui.theme.ObsidianExtendedBase
import org.nexus.android.ui.theme.PaperExtendedBase
import org.nexus.android.ui.theme.PaperLightColorScheme
import org.nexus.android.ui.theme.StudioAmberDarkColorScheme
import org.nexus.android.ui.theme.StudioAmberExtendedBase
import kotlin.math.pow

class Round2GuiPolishTest {

    private fun linearChannel(v: Float): Double =
        if (v <= 0.03928f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)

    private fun relativeLuminance(c: Color): Double =
        0.2126 * linearChannel(c.red) +
            0.7152 * linearChannel(c.green) +
            0.0722 * linearChannel(c.blue)

    private fun contrastRatio(a: Color, b: Color): Double {
        val la = relativeLuminance(a)
        val lb = relativeLuminance(b)
        val lighter = maxOf(la, lb)
        val darker = minOf(la, lb)
        return (lighter + 0.05) / (darker + 0.05)
    }

    private fun assertWcagAa(label: String, fg: Color, bg: Color, minRatio: Double = 4.5) {
        val actual = contrastRatio(fg, bg)
        assertTrue(
            "$label contrast must be >= $minRatio:1, actual=${"%.2f".format(actual)}:1",
            actual >= minRatio,
        )
    }

    @Test
    fun paperLightExtendedAndHeroCtaMeetWcagAa() {
        val ext = PaperExtendedBase
        val card = ext.cardSurface
        val well = ext.wellSurface
        val scheme = PaperLightColorScheme

        assertWcagAa("Paper success on card", ext.success, card)
        assertWcagAa("Paper success on well", ext.success, well)
        assertWcagAa("Paper success on successContainer", ext.success, ext.successContainer)
        assertWcagAa("Paper warning on card", ext.warning, card)
        assertWcagAa("Paper warning on well", ext.warning, well)
        assertWcagAa("Paper warning on warningContainer", ext.warning, ext.warningContainer)
        assertWcagAa("Paper slow on card", ext.slow, card)
        assertWcagAa("Paper slow on slowContainer", ext.slow, ext.slowContainer)
        assertWcagAa("Paper danger on card", ext.danger, card)
        assertWcagAa("Paper danger on dangerContainer", ext.danger, ext.dangerContainer)
        assertWcagAa("Paper muted on card", ext.muted, card)
        assertWcagAa("Paper muted on well", ext.muted, well)
        assertWcagAa("Paper muted on inset", ext.muted, ext.insetSurface)
        assertWcagAa("Paper telemetryDownload on card", ext.telemetryDownload, card)
        assertWcagAa("Paper telemetryDownload on container", ext.telemetryDownload, ext.telemetryDownloadContainer)
        assertWcagAa("Paper protocolQuic on container", ext.protocolQuic, ext.protocolQuicContainer)
        assertWcagAa("Paper protocolTls on container", ext.protocolTls, ext.protocolTlsContainer)
        assertWcagAa("Paper ruleVermilion on container", ext.ruleVermilion, ext.ruleVermilionContainer)
        assertWcagAa("Paper EditorChoiceChip selected", scheme.onPrimaryContainer, scheme.primaryContainer)

        // Hero CTA pairings (opaque fills + white title + hue-tinted secondary cues)
        assertWcagAa("Hero Connected white", Color.White, Color(0xFF047857))
        assertWcagAa("Hero Connected cue", Color(0xFFD1FAE5), Color(0xFF047857))
        assertWcagAa("Hero Standby white", Color.White, Color(0xFF1D4ED8))
        assertWcagAa("Hero Standby cue", Color(0xFFDBEAFE), Color(0xFF1D4ED8))
        assertWcagAa("Hero Starting white", Color.White, Color(0xFF1E40AF))
        assertWcagAa("Hero Error white", Color.White, Color(0xFFB91C1C))
        assertWcagAa("Hero Error cue", Color(0xFFFEE2E2), Color(0xFFB91C1C))
    }

    @Test
    fun obsidianAndStudioAmberSelectedChipsAndSemanticColorsMeetWcagAa() {
        assertWcagAa("Obsidian EditorChoiceChip selected", ObsidianDarkColorScheme.onPrimaryContainer, ObsidianDarkColorScheme.primaryContainer)
        assertWcagAa("Obsidian muted on inset", ObsidianExtendedBase.muted, ObsidianExtendedBase.insetSurface)
        assertWcagAa("Obsidian success on container", ObsidianExtendedBase.success, ObsidianExtendedBase.successContainer)
        assertWcagAa("Obsidian protocolTls on container", ObsidianExtendedBase.protocolTls, ObsidianExtendedBase.protocolTlsContainer)

        assertWcagAa("Amber EditorChoiceChip selected", StudioAmberDarkColorScheme.onPrimaryContainer, StudioAmberDarkColorScheme.primaryContainer)
        assertWcagAa("Amber onPrimary on primary", StudioAmberDarkColorScheme.onPrimary, StudioAmberDarkColorScheme.primary)
        assertWcagAa("Amber protocolTls on container", StudioAmberExtendedBase.protocolTls, StudioAmberExtendedBase.protocolTlsContainer)
    }

    @Test
    fun unifiedLatencyFailureAndFiveTierClassification() {
        assertTrue(isLatencyFailed(0L, "healthy"))
        assertTrue(isLatencyFailed(120L, "timeout"))
        assertTrue(isLatencyFailed(120L, "UNREACHABLE"))
        assertTrue(isLatencyFailed(120L, "error"))
        assertTrue(isLatencyFailed(120L, "circuit_open"))
        assertFalse(isLatencyFailed(-1L, "unknown"))
        assertFalse(isLatencyFailed(42L, "healthy"))

        assertEquals(LatencyTier.UNPROBED, classifyLatencyTier(-1L, "unknown"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(0L, "healthy"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(99L, "error"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(99L, "unreachable"))
        assertEquals(LatencyTier.FAST, classifyLatencyTier(79L, "healthy"))
        assertEquals(LatencyTier.GOOD, classifyLatencyTier(80L, "healthy"))
        assertEquals(LatencyTier.GOOD, classifyLatencyTier(179L, "healthy"))
        assertEquals(LatencyTier.MEDIUM, classifyLatencyTier(180L, "healthy"))
        assertEquals(LatencyTier.MEDIUM, classifyLatencyTier(349L, "healthy"))
        assertEquals(LatencyTier.SLOW, classifyLatencyTier(350L, "healthy"))
        assertEquals(LatencyTier.SLOW, classifyLatencyTier(950L, "degraded"))
    }

    @Test
    fun routeTransitStripResponsiveRulesAndLabels() {
        assertTrue(shouldUseCompactTransitGrid(NexusWindowSizeClass.COMPACT, 1.0f))
        assertTrue(shouldUseCompactTransitGrid(NexusWindowSizeClass.COMPACT, 2.0f))
        assertFalse(shouldUseCompactTransitGrid(NexusWindowSizeClass.MEDIUM, 1.0f))
        assertFalse(shouldUseCompactTransitGrid(NexusWindowSizeClass.MEDIUM, 1.3f))
        assertTrue(shouldUseCompactTransitGrid(NexusWindowSizeClass.MEDIUM, 1.5f))
        assertTrue(shouldUseCompactTransitGrid(NexusWindowSizeClass.MEDIUM, 2.0f))
        assertFalse(shouldUseCompactTransitGrid(NexusWindowSizeClass.EXPANDED, 1.0f))
        assertFalse(shouldUseCompactTransitGrid(NexusWindowSizeClass.EXPANDED, 2.0f))

        val vpnHost = AndroidHostSection(enableLocalProxy = true, localListen = "127.0.0.1:7890")
        assertEquals("TUN · :7890", formatTransitInboundPrimary(AndroidRunMode.VPN, vpnHost))
        assertEquals("代理 :7890", formatTransitInboundPrimary(AndroidRunMode.PROXY_ONLY, vpnHost))
        assertEquals("TUN", formatTransitInboundPrimary(AndroidRunMode.VPN, AndroidHostSection(enableLocalProxy = false)))

        assertEquals("仅代理 3 应用", formatTransitInboundSub(AndroidPerAppMode.INCLUDE, 3, bypassLan = true, allowLan = false))
        assertEquals("绕过 2 应用", formatTransitInboundSub(AndroidPerAppMode.EXCLUDE, 2, bypassLan = true, allowLan = false))
        assertEquals("允许局域网", formatTransitInboundSub(AndroidPerAppMode.OFF, 0, bypassLan = true, allowLan = true))
        assertEquals("绕过局域网", formatTransitInboundSub(AndroidPerAppMode.OFF, 0, bypassLan = true, allowLan = false))
        assertEquals("规则", formatTransitRouteMode("rule"))
        assertEquals("全局", formatTransitRouteMode("global"))
        assertEquals("直连", formatTransitRouteMode("direct"))
    }

    @Test
    fun internalIdResolutionMaskingCyclicNavAndRuleDomainProbe() {
        val doc = WorkspaceDocument(
            outbounds = listOf(
                WorkspaceOutbound(id = "ob_hk_01", tag = "ob_hk_01_deadbeef", name = "HK-01 香港"),
                WorkspaceOutbound(id = "ob_sg_02", tag = "ob_sg_02_cafebabe", name = "SG-02 狮城"),
            ),
            groups = listOf(
                WorkspaceDefaults.canonicalProxyGroup(),
                WorkspaceGroup(id = "grp_stream", tag = "grp_stream_12345678", name = "流媒体"),
            ),
        )

        assertEquals("HK-01 香港", resolveDisplayTargetTag("ob_hk_01_deadbeef", doc))
        assertEquals("流媒体/SG-02 狮城", resolveDisplayTargetTag("grp_stream_12345678/ob_sg_02_cafebabe", doc))
        assertEquals("未命名节点", resolveDisplayTargetTag("ob_orphan_999", doc))
        assertEquals("未命名策略组", resolveDisplayTargetTag("grp_orphan_999", doc))
        assertEquals("直连", resolveDisplayTargetTag("direct", doc))
        assertEquals("拦截", resolveDisplayTargetTag("block", doc))

        val parsed = parseExplainOneline(
            rawOutput = "dns=remote route=rule:2 action=route outbound=grp_stream_12345678/ob_sg_02_cafebabe",
            running = true,
            resolveOutbound = { raw -> resolveDisplayTargetTag(raw, doc) },
        )
        assertNotNull(parsed)
        assertEquals("流媒体/SG-02 狮城", parsed!!.outbound)

        val unmappedParsed = parseExplainOneline(
            rawOutput = "dns=remote route=default action=route outbound=ob_raw_leaked",
            running = false,
        )
        assertEquals("未命名节点", unmappedParsed!!.outbound)

        val maskedLiveRule = LiveRuleSnapshot(index = 1, type = "domain", action = "route", target = "ob_raw_id", summary = "a.com")
        assertEquals("未命名节点", maskedLiveRule.targetLabel)
        val maskedGroupRule = LiveRuleSnapshot(index = 2, type = "domain", action = "route", target = "grp_raw_id", summary = "b.com")
        assertEquals("未命名策略组", maskedGroupRule.targetLabel)

        // Cyclic ↑/↓ navigation
        assertEquals(-1, stepCyclicIndex(0, 1, 0))
        assertEquals(1, stepCyclicIndex(0, 1, 4))
        assertEquals(0, stepCyclicIndex(3, 1, 4))
        assertEquals(3, stepCyclicIndex(0, -1, 4))
        assertEquals(2, stepCyclicIndex(3, -1, 4))

        // Rule domain extraction for live DNS probe
        assertEquals(
            "openai.com",
            extractProbeDomainFromRule(RoutingRuleItem(id = "r1", domains = listOf("domain:openai.com"))),
        )
        assertEquals(
            "api.github.com",
            extractProbeDomainFromRule(RoutingRuleItem(id = "r2", domains = listOf("full:api.github.com"))),
        )
        assertNull(
            extractProbeDomainFromRule(RoutingRuleItem(id = "r3", domains = listOf("regexp:.*\\.google\\.com"))),
        )
        assertNull(
            extractProbeDomainFromRule(RoutingRuleItem(id = "r4", ips = listOf("10.0.0.0/8"))),
        )

        // 3-tier subscription quota classification
        assertEquals(QuotaTier.NORMAL, classifyQuotaTier(74L, 100L))
        assertEquals(QuotaTier.WARNING, classifyQuotaTier(75L, 100L))
        assertEquals(QuotaTier.WARNING, classifyQuotaTier(89L, 100L))
        assertEquals(QuotaTier.CRITICAL, classifyQuotaTier(90L, 100L))
    }
}
