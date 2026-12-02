package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

data class WorkspaceUpgradeOutput(
    val document: WorkspaceDocument,
    val sourceSchemaVersion: Int,
    val hostAutoDetectInterface: Boolean? = null,
    val hostFindProcess: Boolean? = null,
    val warnings: List<String> = emptyList(),
)

/**
 * Exact Kotlin mirror of Core `src/provider/workspace_upgrade.cpp` for atomic SQLite
 * `user_version 1 -> 2` upgrades and transparent v1 portable JSON decoding.
 * Invariant: NEVER bumps `workspace.revision`.
 */
object WorkspaceUpgradeV1ToV2 {
    fun upgradeV1Json(
        root: JSONObject,
        activeProfileId: String = "",
        pinnedProfileIds: Set<String> = emptySet(),
    ): WorkspaceUpgradeOutput {
        val revision = root.optLong("revision", 1L).coerceAtLeast(1L)
        val updatedAtMs = root.optLong("updated_at_ms", 0L).coerceAtLeast(0L)
        val warnings = mutableListOf<String>()

        val v1Profiles = parseV1Profiles(root.optJSONArray("profiles"), pinnedProfileIds)
        val v1Subs = parseV1Subscriptions(root.optJSONArray("subscriptions"))
        val v1Routings = parseV1Routings(root.optJSONArray("routing_profiles"))

        val v1ById = linkedMapOf<String, V1Profile>()
        val usedIds = hashSetOf<String>()
        val usedTags = hashSetOf("direct", "block", WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
        for (p in v1Profiles) {
            if (p.id.isNotEmpty()) {
                v1ById[p.id] = p
                usedIds.add(p.id)
            }
        }

        // 1. Subscriptions
        val v1SubById = linkedMapOf<String, V1Subscription>()
        val outSubs = mutableListOf<SubscriptionItem>()
        for (s in v1Subs) {
            v1SubById[s.id] = s
            outSubs += SubscriptionItem(
                id = s.id,
                name = s.remarks.ifBlank { s.id },
                kind = SubscriptionKind.NODE_LIST,
                fullConfigMode = FullConfigMode.IMPORTED_GRAPH,
                defaultDetourTarget = s.prevProfileId,
                includeRegex = s.includeRegex,
                excludeRegex = s.excludeRegex,
                url = s.url,
                moreUrls = s.moreUrls,
                enabled = s.enabled,
                autoUpdateMinutes = s.autoUpdateMinutes,
                userAgent = s.userAgent,
                requestHeaders = s.requestHeaders,
                usage = s.usage,
                updatedAtMs = s.updatedAtMs,
            )
        }

        // 2. Profiles -> outbounds / groups / raw_configs (with shared chain-hop cloning)
        val outbounds = mutableListOf<WorkspaceOutbound>()
        val groups = mutableListOf<WorkspaceGroup>()
        val rawConfigs = mutableListOf<RawConfigItem>()
        var activeConfigMode = WorkspaceDocument.CONFIG_MODE_WORKSPACE
        var obOrder = 0
        var grpOrder = 1

        fun allocCloneId(base: String): String {
            var cand = base
            var n = 2
            while (!usedIds.add(cand)) {
                cand = "${base}_$n"
                n++
            }
            return cand
        }

        fun allocTag(prefix: String, id: String): String {
            var cand = WorkspaceTags.makeCollisionFreeTag(prefix, id)
            var n = 2
            while (!usedTags.add(cand)) {
                cand = WorkspaceTags.makeCollisionFreeTag(prefix, "$id#$n")
                n++
            }
            return cand
        }

        fun makeOutbound(
            p: V1Profile,
            id: String,
            name: String,
            detour: String,
            subId: String = p.subscriptionId,
            pinned: Boolean = p.pinned,
        ): WorkspaceOutbound {
            val isCustom = p.kind == "custom_outbound"
            return WorkspaceOutbound(
                id = id,
                tag = allocTag("ob_", id),
                name = name.ifBlank { id },
                subscriptionId = subId,
                kind = if (isCustom) OutboundKind.CUSTOM_KDL else OutboundKind.PROTOCOL,
                node = if (isCustom) NodeConfig() else p.node,
                customKdl = if (isCustom) p.customOutboundKdl else "",
                detourTarget = detour,
                pinned = pinned,
                sortOrder = obOrder++,
            )
        }

        for (p in v1Profiles) {
            if (p.id.isEmpty()) continue
            val disp = p.remarks.ifBlank { p.id }
            when (p.kind) {
                "node", "custom_outbound" -> {
                    val sub = v1SubById[p.subscriptionId]
                    val prevId = sub?.prevProfileId.orEmpty()
                    val nextId = sub?.nextProfileId.orEmpty()
                    val nextProfile = if (nextId.isNotEmpty()) v1ById[nextId] else null
                    if (nextProfile != null && (nextProfile.kind == "node" || nextProfile.kind == "custom_outbound")) {
                        val innerId = allocCloneId("${p.id}_mid")
                        outbounds += makeOutbound(p, innerId, "$disp (hop)", prevId, subId = "", pinned = false)
                        outbounds += makeOutbound(nextProfile, p.id, disp, innerId, subId = p.subscriptionId, pinned = p.pinned)
                    } else {
                        outbounds += makeOutbound(p, p.id, disp, prevId)
                    }
                }
                "proxy_chain" -> {
                    val visiting = hashSetOf(p.id)
                    val flatHops = mutableListOf<V1Profile>()
                    val err = expandChain(v1ById, p.hopIds, visiting, flatHops)
                    val hasDup = err == null && flatHops.map { it.id }.toSet().size != flatHops.size
                    if (err != null || flatHops.isEmpty() || hasDup) {
                        val msg = err ?: if (hasDup) "proxy_chain contains duplicate/cyclic hop" else "proxy_chain resolved to zero hops"
                        warnings += "v1 proxy_chain '${p.id}' marked detour_broken: $msg"
                        outbounds += WorkspaceOutbound(
                            id = p.id,
                            tag = allocTag("ob_", p.id),
                            name = disp,
                            subscriptionId = p.subscriptionId,
                            kind = OutboundKind.PROTOCOL,
                            detourBroken = true,
                            pinned = p.pinned,
                            sortOrder = obOrder++,
                        )
                    } else if (flatHops.size == 1) {
                        outbounds += makeOutbound(flatHops[0], p.id, disp, "", subId = p.subscriptionId, pinned = p.pinned)
                    } else {
                        var prevHopId = flatHops[0].id
                        for (i in 1 until flatHops.size - 1) {
                            val hopId = allocCloneId("${p.id}_h$i")
                            val hopName = flatHops[i].remarks.ifBlank { hopId }
                            outbounds += makeOutbound(flatHops[i], hopId, hopName, prevHopId, subId = "", pinned = false)
                            prevHopId = hopId
                        }
                        // Final exit hop preserves chain's `p.id` so routes/groups/telemetry stay intact!
                        outbounds += makeOutbound(flatHops.last(), p.id, disp, prevHopId, subId = p.subscriptionId, pinned = p.pinned)
                    }
                }
                "policy_group" -> {
                    val pg = p.policyGroupObj ?: JSONObject()
                    val strat = pg.optString("strategy", "selector").trim().lowercase()
                    val mode = if (strat in setOf("url-test", "fallback", "load-balance")) strat else "selector"
                    val dynSub = pg.optString("dynamic_sub_id", "").trim()
                    val filters = if (dynSub.isNotEmpty()) {
                        listOf(
                            GroupFilter(
                                subscriptionId = dynSub,
                                includeRegex = pg.optString("include_regex", ""),
                                excludeRegex = pg.optString("exclude_regex", ""),
                            ),
                        )
                    } else {
                        emptyList()
                    }
                    groups += WorkspaceGroup(
                        id = p.id,
                        tag = allocTag("grp_", p.id),
                        name = disp,
                        mode = mode,
                        staticMembers = WorkspaceJsonDecoder.readStringList(pg.optJSONArray("member_ids")),
                        filters = filters,
                        probe = GroupProbeConfig(
                            url = pg.optString("probe_url", "https://www.gstatic.com/generate_204"),
                            intervalMs = pg.optLong("probe_interval_ms", 300_000L).let { if (it > 0L) it else 300_000L },
                            timeoutMs = 5_000L,
                            toleranceMs = pg.optInt("tolerance_ms", 50).coerceAtLeast(0),
                            concurrency = 8,
                            idleTimeoutMs = 300_000L,
                        ),
                        interruptExistConnections = pg.optBoolean("interrupt_exist_connections", false),
                        sortOrder = grpOrder++,
                    )
                }
                "full_custom_kdl" -> {
                    rawConfigs += RawConfigItem(
                        id = p.id,
                        name = disp,
                        subscriptionId = p.subscriptionId,
                        untrusted = p.subscriptionId.isNotEmpty(),
                        overrideDns = false,
                        kdl = p.fullCustomKdl,
                    )
                    if (activeProfileId.isNotEmpty() && activeProfileId == p.id) {
                        activeConfigMode = WorkspaceDocument.rawConfigMode(p.id)
                    }
                }
            }
        }

        // 3. Seed canonical grp_proxy (tag="proxy", filters=[{subscription_id:"*"}])
        var canonical = groups.firstOrNull { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
        if (canonical == null) {
            canonical = WorkspaceDefaults.canonicalProxyGroup()
            groups.add(0, canonical)
        } else {
            val idx = groups.indexOfFirst { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
            canonical = canonical.copy(
                tag = WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG,
                name = canonical.name.ifBlank { "Proxy" },
            )
            groups[idx] = canonical
        }
        if (activeConfigMode == WorkspaceDocument.CONFIG_MODE_WORKSPACE) {
            val idx = groups.indexOfFirst { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
            val gp = groups[idx]
            val updatedGp = when {
                activeProfileId.isNotEmpty() && groups.any { it.id == activeProfileId && it.id != WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID } -> {
                    val members = if (activeProfileId in gp.staticMembers) gp.staticMembers else listOf(activeProfileId) + gp.staticMembers
                    gp.copy(staticMembers = members, selectedTarget = activeProfileId)
                }
                activeProfileId.isNotEmpty() && outbounds.any { it.id == activeProfileId } -> {
                    gp.copy(selectedTarget = activeProfileId)
                }
                outbounds.isNotEmpty() -> {
                    gp.copy(selectedTarget = outbounds.first().id)
                }
                else -> gp
            }
            groups[idx] = updatedGp
        }

        // 4. Routing profiles -> routing_schemes (drop unmodified global/direct presets; hoist host flags)
        var v1ActiveRpId = ""
        var hostAutoDetect: Boolean? = null
        var hostFindProcess: Boolean? = null
        for (rp in v1Routings) {
            if (rp.isActive) {
                v1ActiveRpId = rp.id
                if (rp.autoDetectInterface) hostAutoDetect = true
                if (rp.findProcess) hostFindProcess = true
                break
            }
        }
        val nonPresetCount = v1Routings.count { !isUnmodifiedPreset(it) }
        val outSchemes = mutableListOf<RoutingSchemeItem>()
        for (rp in v1Routings) {
            if (nonPresetCount > 0 && isUnmodifiedPreset(rp)) continue
            val scId = rp.id.ifBlank { WorkspaceDefaults.DEFAULT_ROUTING_SCHEME_ID }
            outSchemes += RoutingSchemeItem(
                id = scId,
                name = rp.name.ifBlank { scId },
                domainStrategy = rp.domainStrategy.ifBlank { "as-is" },
                defaultTarget = WorkspaceTags.normalizeTargetRef(rp.defaultOutbound.ifBlank { "proxy" }),
                rules = rp.rules.map { upgradeV1Rule(it) },
            )
        }
        if (outSchemes.isEmpty()) {
            outSchemes += WorkspaceDefaults.defaultRoutingSchemes()
        }
        val activeSchemeId = if (v1ActiveRpId.isNotEmpty() && outSchemes.any { it.id == v1ActiveRpId }) {
            v1ActiveRpId
        } else {
            outSchemes.first().id
        }

        // 5. DNS (drop 3 dead toggles with warnings) + rule_set_assets -> rule_sets
        val dnsObj = root.optJSONObject("dns")
        val simpleObj = dnsObj?.optJSONObject("simple")
        if (simpleObj != null) {
            if (simpleObj.optBoolean("parallel_query", false)) {
                warnings += "deprecated v1 dns.simple.parallel_query dropped during v2 upgrade"
            }
            if (WorkspaceJsonDecoder.readStringList(simpleObj.optJSONArray("direct_expected_rule_sets")).isNotEmpty()) {
                warnings += "deprecated v1 dns.simple.direct_expected_rule_sets dropped during v2 upgrade"
            }
            if (simpleObj.optBoolean("fake_ip_global", false)) {
                warnings += "deprecated v1 dns.simple.fake_ip_global dropped during v2 upgrade"
            }
        }
        val dns = dnsObj?.let { WorkspaceJsonDecoder.decodeDns(it) } ?: DnsConfig()
        val ruleSets = buildList {
            val arr = root.optJSONArray("rule_set_assets") ?: root.optJSONArray("rule_sets")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { add(WorkspaceJsonDecoder.decodeRuleSetAsset(it)) }
                }
            }
        }

        // 6. Legacy full_template -> raw_configs
        val ftObj = root.optJSONObject("full_template")
        if (ftObj != null && ftObj.optBoolean("enabled", false)) {
            val kdl = ftObj.optString("template_kdl", "").trim()
            if (kdl.isNotEmpty()) {
                rawConfigs += RawConfigItem(
                    id = "raw_full_template",
                    name = "Legacy Template",
                    untrusted = false,
                    overrideDns = false,
                    kdl = ftObj.optString("template_kdl", ""),
                )
            }
        }

        val doc = WorkspaceDocument(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = revision,
            updatedAtMs = updatedAtMs,
            activeConfigMode = activeConfigMode,
            activeRoutingSchemeId = activeSchemeId,
            outbounds = outbounds,
            groups = groups,
            subscriptions = outSubs,
            routingSchemes = outSchemes,
            dns = dns,
            ruleSets = ruleSets,
            rawConfigs = rawConfigs,
        )
        return WorkspaceUpgradeOutput(
            document = doc,
            sourceSchemaVersion = 1,
            hostAutoDetectInterface = hostAutoDetect,
            hostFindProcess = hostFindProcess,
            warnings = warnings,
        )
    }

    private fun isUnmodifiedPreset(rp: V1RoutingProfile): Boolean {
        val idL = rp.id.trim().lowercase()
        val defL = rp.defaultOutbound.trim().lowercase()
        return rp.rules.isEmpty() &&
            ((idL == "global" && (defL == "proxy" || defL.isEmpty())) ||
                (idL == "direct" && defL == "direct"))
    }

    private fun upgradeV1Rule(obj: JSONObject): RoutingRuleItem {
        val targetType = obj.optString("target_type", "proxy").trim().lowercase()
        val targetProfileId = obj.optString("target_profile_id", "").trim()
        val target = when {
            targetType == "direct" -> "direct"
            targetType == "block" || targetType == "reject" -> "block"
            targetType == "profile_id" && targetProfileId.isNotEmpty() -> targetProfileId
            else -> WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID
        }
        return RoutingRuleItem(
            id = obj.optString("id", ""),
            enabled = obj.optBoolean("enabled", true),
            locked = obj.optBoolean("locked", false),
            scope = obj.optString("scope", "both"),
            target = target,
            domains = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("domains")),
            ips = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("ips")),
            ruleSets = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("rule_sets")),
            ports = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("ports")),
            networks = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("networks")),
            protocols = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("protocols")),
            desktopProcess = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("desktop_process")),
            androidPackages = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("android_packages")),
            tlsFragment = obj.optBoolean("tls_fragment", false),
        )
    }

    private fun isV1Xhttp(p: V1Profile): Boolean = WorkspaceUpgradeV1Parsers.isV1Xhttp(p)

    private fun expandChain(
        byId: Map<String, V1Profile>,
        hopIds: List<String>,
        visiting: MutableSet<String>,
        flatHops: MutableList<V1Profile>,
    ): String? = WorkspaceUpgradeV1Parsers.expandChain(byId, hopIds, visiting, flatHops)

    private fun parseV1Profiles(arr: JSONArray?, pinnedIds: Set<String>): List<V1Profile> =
        WorkspaceUpgradeV1Parsers.parseV1Profiles(arr, pinnedIds)

    private fun parseV1Subscriptions(arr: JSONArray?): List<V1Subscription> =
        WorkspaceUpgradeV1Parsers.parseV1Subscriptions(arr)

    private fun parseV1Routings(arr: JSONArray?): List<V1RoutingProfile> =
        WorkspaceUpgradeV1Parsers.parseV1Routings(arr)
}
