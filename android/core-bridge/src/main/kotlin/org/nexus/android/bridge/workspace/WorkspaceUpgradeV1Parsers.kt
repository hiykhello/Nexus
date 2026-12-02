package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

internal data class V1Profile(
    val id: String,
    val remarks: String,
    val subscriptionId: String,
    val kind: String,
    val node: NodeConfig,
    val customOutboundKdl: String,
    val fullCustomKdl: String,
    val policyGroupObj: JSONObject?,
    val hopIds: List<String>,
    val pinned: Boolean = false,
)

internal data class V1Subscription(
    val id: String,
    val remarks: String,
    val url: String,
    val moreUrls: List<String>,
    val enabled: Boolean,
    val autoUpdateMinutes: Int,
    val userAgent: String,
    val requestHeaders: Map<String, String>,
    val includeRegex: String,
    val excludeRegex: String,
    val prevProfileId: String,
    val nextProfileId: String,
    val updatedAtMs: Long,
    val usage: SubscriptionUsage,
)

internal data class V1RoutingProfile(
    val id: String,
    val name: String,
    val isActive: Boolean,
    val domainStrategy: String,
    val defaultOutbound: String,
    val autoDetectInterface: Boolean,
    val findProcess: Boolean,
    val rules: List<JSONObject>,
)

internal object WorkspaceUpgradeV1Parsers {
    fun isV1Xhttp(p: V1Profile): Boolean {
        if (p.kind != "node") return false
        val pr = p.node.protocol.trim().lowercase()
        val tr = p.node.transport.type.trim().lowercase()
        return pr == "vless" && (tr == "xhttp" || tr == "splithttp")
    }

    fun expandChain(
        byId: Map<String, V1Profile>,
        hopIds: List<String>,
        visiting: MutableSet<String>,
        flatHops: MutableList<V1Profile>,
    ): String? {
        if (hopIds.isEmpty()) return "proxy_chain has no hops"
        for (hid in hopIds) {
            val hp = byId[hid] ?: return "proxy_chain hop not found: $hid"
            if (hid in visiting) return "proxy_chain cycle detected at: $hid"
            when (hp.kind) {
                "full_custom_kdl" -> return "proxy_chain cannot include full_custom_kdl hop: $hid"
                "policy_group" -> return "proxy_chain hop '$hid' targets policy_group; v2 detour_target requires leaf outbound"
                "proxy_chain" -> {
                    visiting.add(hid)
                    val err = expandChain(byId, hp.hopIds, visiting, flatHops)
                    visiting.remove(hid)
                    if (err != null) return err
                }
                "node", "custom_outbound" -> {
                    if (isV1Xhttp(hp)) return "proxy_chain cannot include vless+xhttp hop: $hid"
                    flatHops += hp
                }
                else -> return "unsupported proxy_chain hop kind '${hp.kind}' on $hid"
            }
        }
        return null
    }

    fun parseV1Profiles(arr: JSONArray?, pinnedIds: Set<String>): List<V1Profile> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = obj.optString("id", "").trim()
                val pcObj = obj.optJSONObject("proxy_chain")
                add(
                    V1Profile(
                        id = id,
                        remarks = obj.optString("remarks", ""),
                        subscriptionId = obj.optString("subscription_id", ""),
                        kind = obj.optString("kind", "node").trim().lowercase(),
                        node = obj.optJSONObject("node")?.let { WorkspaceJsonDecoder.decodeNode(it) } ?: NodeConfig(),
                        customOutboundKdl = obj.optString("custom_outbound_kdl", ""),
                        fullCustomKdl = obj.optString("full_custom_kdl", ""),
                        policyGroupObj = obj.optJSONObject("policy_group"),
                        hopIds = WorkspaceJsonDecoder.readStringList(pcObj?.optJSONArray("hop_ids")),
                        pinned = id in pinnedIds || obj.optBoolean("pinned", false),
                    ),
                )
            }
        }
    }

    fun parseV1Subscriptions(arr: JSONArray?): List<V1Subscription> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val uObj = obj.optJSONObject("usage")
                add(
                    V1Subscription(
                        id = obj.optString("id", "").trim(),
                        remarks = obj.optString("remarks", ""),
                        url = obj.optString("url", ""),
                        moreUrls = WorkspaceJsonDecoder.readStringList(obj.optJSONArray("more_urls")),
                        enabled = obj.optBoolean("enabled", true),
                        autoUpdateMinutes = obj.optInt("auto_update_minutes", 0),
                        userAgent = obj.optString("user_agent", ""),
                        requestHeaders = WorkspaceJsonDecoder.readStringMap(obj.optJSONObject("request_headers")),
                        includeRegex = obj.optString("include_regex", ""),
                        excludeRegex = obj.optString("exclude_regex", ""),
                        prevProfileId = obj.optString("prev_profile_id", ""),
                        nextProfileId = obj.optString("next_profile_id", ""),
                        updatedAtMs = obj.optLong("updated_at_ms", 0L),
                        usage = if (uObj != null) WorkspaceJsonDecoder.decodeSubUsage(uObj) else SubscriptionUsage(),
                    ),
                )
            }
        }
    }

    fun parseV1Routings(arr: JSONArray?): List<V1RoutingProfile> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val rArr = obj.optJSONArray("rules")
                val rules = buildList {
                    if (rArr != null) {
                        for (j in 0 until rArr.length()) rArr.optJSONObject(j)?.let { add(it) }
                    }
                }
                add(
                    V1RoutingProfile(
                        id = obj.optString("id", "").trim(),
                        name = obj.optString("name", ""),
                        isActive = obj.optBoolean("is_active", false),
                        domainStrategy = obj.optString("domain_strategy", "as-is"),
                        defaultOutbound = obj.optString("default_outbound", "proxy"),
                        autoDetectInterface = obj.optBoolean("auto_detect_interface", false),
                        findProcess = obj.optBoolean("find_process", false),
                        rules = rules,
                    ),
                )
            }
        }
    }
}
