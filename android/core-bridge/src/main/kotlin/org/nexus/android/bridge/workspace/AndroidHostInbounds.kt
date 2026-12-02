package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

data class HostInboundConfig(
    val tag: String = "",
    val type: String,
    val enabled: Boolean = true,
    val listen: String = "",
    val allowLan: Boolean = false,
    val username: String = "",
    val password: String = "",
    val interfaceName: String = "",
    val deviceMode: String = "",
    val mtu: Int = 1500,
    val inet4Address: String = "",
    val inet6Address: String = "",
    val autoRoute: Boolean = false,
    val strictRoute: Boolean = false,
    val routeExcludePrivate: Boolean = true,
    val routeExclude: List<String> = emptyList(),
    val endpointIndependentNat: Boolean? = null,
)

internal object AndroidHostInbounds {
    fun isLoopbackListen(listen: String): Boolean {
        val trimmed = listen.trim()
        if (trimmed.isEmpty()) return false
        val host = if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1) return false
            if (close + 1 < trimmed.length && trimmed[close + 1] != ':') return false
            trimmed.substring(1, close).lowercase()
        } else {
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0) return false
            val h = trimmed.substring(0, colon)
            if (h.contains(':')) return false
            h.lowercase()
        }
        if (host == "::1" || host == "0:0:0:0:0:0:0:1" || host == "0000:0000:0000:0000:0000:0000:0000:0001" || host == "localhost") {
            return true
        }
        val parts = host.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { p ->
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return false
            val v = p.toIntOrNull() ?: return false
            if (v !in 0..255) return false
            v
        }
        return octets[0] == 127
    }

    fun shouldAttachLanAuth(
        tag: String,
        listen: String,
        allowLan: Boolean,
        username: String,
        password: String,
    ): Boolean {
        if (username.isEmpty() || password.isEmpty()) return false
        if (allowLan) return true
        if (tag == "lan-in") return true
        return !isLoopbackListen(listen)
    }

    fun toJsonArray(
        android: AndroidHostSection,
        explicitInbounds: List<HostInboundConfig> = emptyList(),
        includeAuthPassword: Boolean,
    ): JSONArray {
        val arr = JSONArray()
        if (explicitInbounds.isNotEmpty()) {
            explicitInbounds.forEach { arr.put(encodeInbound(it, includeAuthPassword)) }
            return arr
        }
        if (android.runMode == AndroidRunMode.VPN) {
            arr.put(
                JSONObject().apply {
                    put("tag", "tun-in")
                    put("type", "tun")
                    put("enabled", true)
                    put("mtu", android.tunMtu.coerceIn(1280, 9000))
                    put("endpoint_independent_nat", false)
                },
            )
        }
        val anyLocal = android.enableLocalProxy || android.enableHttp || android.enableSocks
        if (android.enableLocalProxy || (android.runMode == AndroidRunMode.PROXY_ONLY && !anyLocal)) {
            val listen = android.localListen.ifBlank { "127.0.0.1:10808" }
            arr.put(buildProxyInbound("local-mixed", "mixed", listen, android, includeAuthPassword))
        }
        if (android.enableHttp && android.httpListen.isNotBlank()) {
            arr.put(buildProxyInbound("local-http", "http", android.httpListen, android, includeAuthPassword))
        }
        if (android.enableSocks && android.socksListen.isNotBlank()) {
            arr.put(buildProxyInbound("local-socks", "socks5", android.socksListen, android, includeAuthPassword))
        }
        return arr
    }

    fun encodeInbound(inbound: HostInboundConfig, includeAuthPassword: Boolean): JSONObject = JSONObject().apply {
        if (inbound.tag.isNotEmpty()) put("tag", inbound.tag)
        put("type", inbound.type)
        put("enabled", inbound.enabled)
        if (inbound.type.equals("tun", ignoreCase = true)) {
            if (inbound.interfaceName.isNotEmpty()) put("interface_name", inbound.interfaceName)
            if (inbound.deviceMode.isNotEmpty()) put("device_mode", inbound.deviceMode)
            put("mtu", inbound.mtu)
            if (inbound.inet4Address.isNotEmpty()) put("inet4_address", inbound.inet4Address)
            if (inbound.inet6Address.isNotEmpty()) put("inet6_address", inbound.inet6Address)
            put("auto_route", inbound.autoRoute)
            put("strict_route", inbound.strictRoute)
            put("route_exclude_private", inbound.routeExcludePrivate)
            if (inbound.routeExclude.isNotEmpty()) {
                put("route_exclude", WorkspaceJsonCodec.toJsonStringArray(inbound.routeExclude))
            }
            inbound.endpointIndependentNat?.let { put("endpoint_independent_nat", it) }
        } else {
            if (inbound.listen.isNotEmpty()) put("listen", inbound.listen)
            put("allow_lan", inbound.allowLan)
            if (inbound.username.isNotEmpty()) put("username", inbound.username)
            if (includeAuthPassword && inbound.password.isNotEmpty()) put("password", inbound.password)
        }
    }

    fun decodeInbounds(arr: JSONArray): List<HostInboundConfig> = buildList(arr.length()) {
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i)
                ?: throw IllegalArgumentException("host.json inbound at index $i must be a JSON object")
            val type = obj.optString("type", "").trim()
            require(type.isNotEmpty()) { "host.json inbound at index $i missing required type" }
            val mtu = if (obj.has("mtu") && !obj.isNull("mtu")) {
                val rawMtu = obj.opt("mtu")
                val parsed = when (rawMtu) {
                    is Int -> rawMtu
                    is Long -> if (rawMtu in Int.MIN_VALUE..Int.MAX_VALUE) rawMtu.toInt() else -1
                    else -> throw IllegalArgumentException("host.json inbound mtu must be an integer")
                }
                require(parsed in 0..65535) { "host.json inbound mtu out of range (0..65535): $parsed" }
                parsed
            } else {
                1500
            }
            val eim = if (obj.has("endpoint_independent_nat") && !obj.isNull("endpoint_independent_nat")) {
                val rawEim = obj.opt("endpoint_independent_nat")
                require(rawEim is Boolean) { "host.json inbound endpoint_independent_nat must be boolean" }
                rawEim
            } else {
                null
            }
            add(
                HostInboundConfig(
                    tag = obj.optString("tag", ""),
                    type = type,
                    enabled = obj.optBoolean("enabled", true),
                    listen = obj.optString("listen", ""),
                    allowLan = obj.optBoolean("allow_lan", false),
                    username = obj.optString("username", ""),
                    password = obj.optString("password", ""),
                    interfaceName = obj.optString("interface_name", ""),
                    deviceMode = obj.optString("device_mode", ""),
                    mtu = mtu,
                    inet4Address = obj.optString("inet4_address", ""),
                    inet6Address = obj.optString("inet6_address", ""),
                    autoRoute = obj.optBoolean("auto_route", false),
                    strictRoute = obj.optBoolean("strict_route", false),
                    routeExcludePrivate = obj.optBoolean("route_exclude_private", true),
                    routeExclude = WorkspaceJsonCodec.readStringList(obj.optJSONArray("route_exclude")),
                    endpointIndependentNat = eim,
                ),
            )
        }
    }

    private fun buildProxyInbound(
        tag: String,
        type: String,
        listen: String,
        android: AndroidHostSection,
        includeAuthPassword: Boolean,
    ): JSONObject = JSONObject().apply {
        put("tag", tag)
        put("type", type)
        put("enabled", true)
        put("listen", listen)
        put("allow_lan", android.allowLan)
        if (shouldAttachLanAuth(tag, listen, android.allowLan, android.lanUsername, android.lanPassword)) {
            put("username", android.lanUsername)
            if (includeAuthPassword) {
                put("password", android.lanPassword)
            }
        }
    }
}
