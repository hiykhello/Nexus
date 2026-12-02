package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

/**
 * Layer 1 portable `workspace.json` decoder for Workspace v2 with transparent v1 -> v2 upgrade.
 * Rejects unsupported future `schema_version > 2` fail-closed.
 */
internal object WorkspaceJsonDecoder {
    fun decode(rawJson: String, activeProfileId: String = ""): WorkspaceDocument =
        decodeWithUpgradeInfo(rawJson, activeProfileId).document

    fun decodeWithUpgradeInfo(rawJson: String, activeProfileId: String = ""): WorkspaceUpgradeOutput {
        val root = JSONObject(rawJson)
        val version = root.optInt("schema_version", WorkspaceDocument.SCHEMA_VERSION)
        require(version == 1 || version == WorkspaceDocument.SCHEMA_VERSION) {
            "Unsupported workspace schema_version: $version"
        }
        if (version == 1) {
            return WorkspaceUpgradeV1ToV2.upgradeV1Json(root, activeProfileId = activeProfileId)
        }
        val outbounds = decodeArray(root.optJSONArray("outbounds")) { decodeOutbound(it) }
        val groups = decodeArray(root.optJSONArray("groups")) { decodeGroup(it) }
            .ifEmpty { listOf(WorkspaceDefaults.canonicalProxyGroup()) }
        val subscriptions = decodeArray(root.optJSONArray("subscriptions")) { decodeSubscription(it) }
        val schemes = decodeArray(root.optJSONArray("routing_schemes")) { decodeRoutingScheme(it) }
            .ifEmpty { WorkspaceDefaults.defaultRoutingSchemes() }
        val dns = root.optJSONObject("dns")?.let { decodeDns(it) } ?: DnsConfig()
        val ruleSets = decodeArray(root.optJSONArray("rule_sets")) { decodeRuleSetAsset(it) }
        val rawConfigs = decodeArray(root.optJSONArray("raw_configs")) { decodeRawConfig(it) }
        val activeScheme = root.optString("active_routing_scheme_id", "").trim()
            .takeIf { id -> schemes.any { it.id == id } }
            ?: schemes.first().id
        val doc = WorkspaceDocument(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = root.optLong("revision", 1L).coerceAtLeast(1L),
            updatedAtMs = root.optLong("updated_at_ms", 0L).coerceAtLeast(0L),
            activeConfigMode = root.optString("active_config_mode", WorkspaceDocument.CONFIG_MODE_WORKSPACE)
                .ifBlank { WorkspaceDocument.CONFIG_MODE_WORKSPACE },
            activeRoutingSchemeId = activeScheme,
            outbounds = outbounds,
            groups = groups,
            subscriptions = subscriptions,
            routingSchemes = schemes,
            dns = dns,
            ruleSets = ruleSets,
            rawConfigs = rawConfigs,
        )
        return WorkspaceUpgradeOutput(document = doc, sourceSchemaVersion = 2)
    }

    fun decodeOutbound(obj: JSONObject): WorkspaceOutbound {
        val id = obj.optString("id", "").trim()
        val tag = obj.optString("tag", "").trim().ifEmpty { WorkspaceTags.makeCollisionFreeTag("ob_", id) }
        return WorkspaceOutbound(
            id = id,
            tag = tag,
            name = obj.optString("name", "").ifBlank { id },
            subscriptionId = obj.optString("subscription_id", ""),
            kind = OutboundKind.fromWire(obj.optString("kind", OutboundKind.PROTOCOL.wire)),
            node = obj.optJSONObject("node")?.let { decodeNode(it) } ?: NodeConfig(),
            customKdl = obj.optString("custom_kdl", ""),
            detourTarget = obj.optString("detour_target", ""),
            detourBroken = obj.optBoolean("detour_broken", false),
            pinned = obj.optBoolean("pinned", false),
            sortOrder = obj.optInt("sort_order", 0),
        )
    }

    fun decodeGroup(obj: JSONObject): WorkspaceGroup {
        val id = obj.optString("id", "").trim()
        val tag = if (id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
            WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG
        } else {
            obj.optString("tag", "").trim().ifEmpty { WorkspaceTags.makeCollisionFreeTag("grp_", id) }
        }
        val pObj = obj.optJSONObject("probe")
        val filters = decodeArray(obj.optJSONArray("filters")) { f ->
            GroupFilter(
                subscriptionId = f.optString("subscription_id", "*"),
                includeRegex = f.optString("include_regex", ""),
                excludeRegex = f.optString("exclude_regex", ""),
            )
        }
        return WorkspaceGroup(
            id = id,
            tag = tag,
            name = obj.optString("name", "").ifBlank { if (id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) "Proxy" else id },
            sourceName = obj.optString("source_name", ""),
            mode = obj.optString("mode", "selector"),
            subscriptionId = obj.optString("subscription_id", ""),
            staticMembers = readStringList(obj.optJSONArray("static_members")),
            filters = filters,
            probe = if (pObj != null) {
                GroupProbeConfig(
                    url = pObj.optString("url", "https://www.gstatic.com/generate_204"),
                    intervalMs = pObj.optLong("interval_ms", 300_000L),
                    timeoutMs = pObj.optLong("timeout_ms", 5_000L),
                    toleranceMs = pObj.optInt("tolerance_ms", 50),
                    concurrency = pObj.optInt("concurrency", 8).coerceAtLeast(1),
                    idleTimeoutMs = pObj.optLong("idle_timeout_ms", 300_000L),
                )
            } else {
                GroupProbeConfig()
            },
            interruptExistConnections = obj.optBoolean("interrupt_exist_connections", false),
            selectedTarget = obj.optString("selected_target", ""),
            sortOrder = obj.optInt("sort_order", 0),
        )
    }

    fun decodeNode(obj: JSONObject): NodeConfig {
        val tlsObj = obj.optJSONObject("tls")
        val trObj = obj.optJSONObject("transport")
        val muxObj = obj.optJSONObject("multiplex")
        val exObj = obj.optJSONObject("extra")
        return NodeConfig(
            protocol = obj.optString("protocol", "vless"),
            server = obj.optString("server", ""),
            port = obj.optInt("port", 443),
            username = obj.optString("username", ""),
            password = obj.optString("password", ""),
            method = obj.optString("method", ""),
            flow = obj.optString("flow", ""),
            packetEncoding = obj.optString("packet_encoding", ""),
            tls = if (tlsObj != null) {
                NodeTlsConfig(
                    enabled = tlsObj.optBoolean("enabled", true),
                    sni = tlsObj.optString("sni", ""),
                    fingerprint = tlsObj.optString("fingerprint", ""),
                    keyExchange = tlsObj.optString("key_exchange", ""),
                    caPem = tlsObj.optString("ca_pem", ""),
                    certSha256 = readStringList(tlsObj.optJSONArray("cert_sha256")),
                    realityPublicKey = tlsObj.optString("reality_public_key", ""),
                    realityShortId = tlsObj.optString("reality_short_id", ""),
                    echMode = tlsObj.optString("ech_mode", ""),
                    echConfig = tlsObj.optString("ech_config", ""),
                    echQueryServerName = tlsObj.optString("ech_query_server_name", ""),
                    fragment = tlsObj.optBoolean("fragment", false),
                    recordFragment = tlsObj.optBoolean("record_fragment", false),
                )
            } else NodeTlsConfig(),
            transport = if (trObj != null) {
                NodeTransportConfig(
                    type = NodeTransportConfig.normalizeType(trObj.optString("type", "")),
                    host = trObj.optString("host", ""),
                    path = trObj.optString("path", ""),
                    serviceName = trObj.optString("service_name", ""),
                    authority = trObj.optString("authority", ""),
                    xhttpMode = trObj.optString("xhttp_mode", ""),
                    xhttpProtocol = trObj.optString("xhttp_protocol", ""),
                    headers = readStringMap(trObj.optJSONObject("headers")),
                    maxEarlyData = trObj.optInt("max_early_data", 0).coerceAtLeast(0),
                    earlyDataHeaderName = trObj.optString("early_data_header_name", ""),
                    grpcIdleTimeoutMs = trObj.optInt("grpc_idle_timeout_ms", 0).coerceAtLeast(0),
                    grpcPingTimeoutMs = trObj.optInt("grpc_ping_timeout_ms", 0).coerceAtLeast(0),
                    grpcPermitWithoutStream = trObj.optBoolean("grpc_permit_without_stream", false),
                )
            } else NodeTransportConfig(),
            multiplex = if (muxObj != null) {
                NodeMultiplexConfig(
                    enabled = muxObj.optBoolean("enabled", false),
                    protocol = muxObj.optString("protocol", ""),
                    maxConnections = muxObj.optInt("max_connections", 0),
                    padding = muxObj.optBoolean("padding", false),
                )
            } else NodeMultiplexConfig(),
            extra = if (exObj != null) decodeNodeExtra(exObj) else NodeExtraConfig(),
        )
    }

    private fun decodeNodeExtra(obj: JSONObject): NodeExtraConfig = NodeExtraConfig(
        hy2Ports = obj.optString("hy2_ports", ""),
        hy2HopIntervalMs = obj.optInt("hy2_hop_interval_ms", 0),
        hy2UpMbps = obj.optInt("hy2_up_mbps", 0),
        hy2DownMbps = obj.optInt("hy2_down_mbps", 0),
        hy2SalamanderPassword = obj.optString("hy2_salamander_password", ""),
        tuicCongestionControl = obj.optString("tuic_congestion_control", ""),
        tuicUdpOverStream = obj.optBoolean("tuic_udp_over_stream", false),
        wgPeerPublicKey = obj.optString("wg_peer_public_key", ""),
        wgPresharedKey = obj.optString("wg_preshared_key", ""),
        wgLocalAddresses = readStringList(obj.optJSONArray("wg_local_addresses")),
        wgReserved = obj.optString("wg_reserved", ""),
        wgMtu = obj.optInt("wg_mtu", 0),
        masqueMode = obj.optString("masque_mode", ""),
        masquePath = obj.optString("masque_path", ""),
        masqueLocalAddresses = readStringList(obj.optJSONArray("masque_local_addresses")),
        naiveProtocol = obj.optString("naive_protocol", ""),
        snellVersion = obj.optInt("snell_version", 0),
        snellObfs = obj.optString("snell_obfs", ""),
        snellObfsHost = obj.optString("snell_obfs_host", ""),
        sshHostKeySha256 = readStringList(obj.optJSONArray("ssh_host_key_sha256")),
    )

    fun decodeSubUsage(uObj: JSONObject): SubscriptionUsage = SubscriptionUsage(
        uploadBytes = uObj.optLong("upload_bytes", 0L),
        downloadBytes = uObj.optLong("download_bytes", 0L),
        totalBytes = uObj.optLong("total_bytes", 0L),
        expireUnixSec = uObj.optLong("expire_unix_sec", 0L),
        profileTitle = uObj.optString("profile_title", ""),
        webPageUrl = uObj.optString("web_page_url", ""),
        supportUrl = uObj.optString("support_url", ""),
    )

    fun decodeSubscription(obj: JSONObject): SubscriptionItem {
        val uObj = obj.optJSONObject("usage")
        val id = obj.optString("id", "").trim()
        return SubscriptionItem(
            id = id,
            name = obj.optString("name", "").ifBlank { obj.optString("remarks", "").ifBlank { id } },
            kind = SubscriptionKind.fromWire(obj.optString("kind", SubscriptionKind.NODE_LIST.wire)),
            fullConfigMode = FullConfigMode.fromWire(obj.optString("full_config_mode", FullConfigMode.IMPORTED_GRAPH.wire)),
            defaultDetourTarget = obj.optString("default_detour_target", ""),
            defaultDetourBroken = obj.optBoolean("default_detour_broken", false),
            includeRegex = obj.optString("include_regex", ""),
            excludeRegex = obj.optString("exclude_regex", ""),
            url = obj.optString("url", ""),
            moreUrls = readStringList(obj.optJSONArray("more_urls")),
            enabled = obj.optBoolean("enabled", true),
            autoUpdateMinutes = obj.optInt("auto_update_minutes", 0),
            userAgent = obj.optString("user_agent", ""),
            requestHeaders = readStringMap(obj.optJSONObject("request_headers")),
            usage = if (uObj != null) decodeSubUsage(uObj) else SubscriptionUsage(),
            updatedAtMs = obj.optLong("updated_at_ms", 0L),
        )
    }

    fun decodeRoutingScheme(obj: JSONObject): RoutingSchemeItem = RoutingSchemeItem(
        id = obj.optString("id", WorkspaceDefaults.DEFAULT_ROUTING_SCHEME_ID),
        name = obj.optString("name", "默认分流"),
        sourceSubscriptionId = obj.optString("source_subscription_id", ""),
        domainStrategy = obj.optString("domain_strategy", "as-is"),
        defaultTarget = WorkspaceTags.normalizeTargetRef(
            obj.optString("default_target", WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID)
                .ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID },
        ),
        rules = decodeArray(obj.optJSONArray("rules")) { decodeRoutingRule(it) },
    )

    private fun decodeRoutingRule(obj: JSONObject): RoutingRuleItem = RoutingRuleItem(
        id = obj.optString("id", ""),
        enabled = obj.optBoolean("enabled", true),
        locked = obj.optBoolean("locked", false),
        scope = obj.optString("scope", "both"),
        target = WorkspaceTags.normalizeTargetRef(
            obj.optString("target", WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID)
                .ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID },
        ),
        targetMissing = obj.optBoolean("target_missing", false),
        invert = obj.optBoolean("invert", false),
        domains = readStringList(obj.optJSONArray("domains")),
        ips = readStringList(obj.optJSONArray("ips")),
        ruleSets = readStringList(obj.optJSONArray("rule_sets")),
        ports = readStringList(obj.optJSONArray("ports")),
        sourceIps = readStringList(obj.optJSONArray("source_ips")),
        sourcePorts = readStringList(obj.optJSONArray("source_ports")),
        networks = readStringList(obj.optJSONArray("networks")),
        protocols = readStringList(obj.optJSONArray("protocols")),
        desktopProcess = readStringList(obj.optJSONArray("desktop_process")),
        androidPackages = readStringList(obj.optJSONArray("android_packages")),
        tlsFragment = obj.optBoolean("tls_fragment", false),
    )

    fun decodeDns(obj: JSONObject): DnsConfig {
        val sObj = obj.optJSONObject("simple")
        val simple = if (sObj != null) {
            val hostsMap = linkedMapOf<String, String>()
            sObj.optJSONObject("hosts")?.let { h ->
                val keys = h.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val rawVal = h.opt(k)
                    val resolved = when (rawVal) {
                        is String -> rawVal.trim()
                        is JSONArray -> (0 until rawVal.length()).mapNotNull { i -> rawVal.optString(i, "").takeIf { it.isNotBlank() } }.firstOrNull().orEmpty()
                        else -> ""
                    }
                    if (k.isNotBlank() && resolved.isNotEmpty()) hostsMap[k] = resolved
                }
            }
            val customServers = decodeArray(sObj.optJSONArray("custom_servers")) { cs ->
                DnsServerEntry(
                    tag = cs.optString("tag", ""),
                    address = cs.optString("address", ""),
                    detourTarget = cs.optString("detour_target", ""),
                    domains = readStringList(cs.optJSONArray("domains")),
                    ruleSets = readStringList(cs.optJSONArray("rule_sets")),
                )
            }
            SimpleDnsConfig(
                bootstrapDns = sObj.optString("bootstrap_dns", "223.5.5.5"),
                directDns = readStringList(sObj.optJSONArray("direct_dns")).ifEmpty { listOf("local", "223.5.5.5") },
                remoteDns = readStringList(sObj.optJSONArray("remote_dns")).ifEmpty { listOf("https://1.1.1.1/dns-query") },
                remoteDetourTarget = WorkspaceTags.normalizeTargetRef(
                    sObj.optString("remote_detour_target", WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID)
                        .ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID },
                ),
                customServers = customServers,
                fakeIpEnabled = sObj.optBoolean("fake_ip_enabled", false),
                fakeIpV4Pool = sObj.optString("fake_ip_v4_pool", "198.18.0.0/16"),
                fakeIpV6Pool = sObj.optString("fake_ip_v6_pool", "fc00::/18"),
                blockAaaa = sObj.optBoolean("block_aaaa", false),
                blockSvcbHttps = sObj.optBoolean("block_svcb_https", false),
                serveStaleSeconds = sObj.optInt("serve_stale_seconds", 0),
                useSystemHosts = sObj.optBoolean("use_system_hosts", true),
                hosts = hostsMap,
                strategy = sObj.optString("strategy", "prefer_ipv4"),
            )
        } else SimpleDnsConfig()
        return DnsConfig(
            mode = obj.optString("mode", "simple"),
            simple = simple,
            rawKdl = obj.optString("raw_kdl", ""),
        )
    }

    fun decodeRuleSetAsset(obj: JSONObject): RuleSetAsset = RuleSetAsset(
        tag = obj.optString("tag", ""),
        sourceType = obj.optString("source_type", "local"),
        format = obj.optString("format", "nxmm"),
        path = obj.optString("path", ""),
        url = obj.optString("url", ""),
        sha256 = obj.optString("sha256", ""),
        downloadDetour = obj.optString("download_detour", ""),
        sourceSubscriptionId = obj.optString("source_subscription_id", ""),
        updateIntervalMs = obj.optLong("update_interval_ms", 3_600_000L),
    )

    fun decodeRawConfig(obj: JSONObject): RawConfigItem = RawConfigItem(
        id = obj.optString("id", "").trim(),
        name = obj.optString("name", ""),
        subscriptionId = obj.optString("subscription_id", ""),
        untrusted = obj.optBoolean("untrusted", false),
        overrideDns = obj.optBoolean("override_dns", false),
        kdl = obj.optString("kdl", ""),
    )

    fun readStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotEmpty()) add(s)
            }
        }
    }

    fun readStringMap(obj: JSONObject?): Map<String, String> {
        if (obj == null) return emptyMap()
        val out = linkedMapOf<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = obj.optString(k, "")
        }
        return out
    }

    private inline fun <T> decodeArray(arr: JSONArray?, mapper: (JSONObject) -> T): List<T> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { add(mapper(it)) }
            }
        }
    }
}
