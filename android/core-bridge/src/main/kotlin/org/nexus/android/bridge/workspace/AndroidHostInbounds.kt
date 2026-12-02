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
    fun isIpv6Loopback(rawHost: String): Boolean {
        val trimmed = rawHost.trim()
        val host = if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length >= 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        if (host.isEmpty() || !host.contains(':')) return false
        fun parseIpv4Tail(tok: String): Pair<Int, Int>? {
            val parts = tok.split('.')
            if (parts.size != 4) return null
            val oct = IntArray(4)
            for (i in 0 until 4) {
                val p = parts[i]
                if (p.isEmpty() || p.length > 3 || (p.length > 1 && p[0] == '0') || !p.all { it in '0'..'9' }) {
                    return null
                }
                val v = p.toIntOrNull() ?: return null
                if (v !in 0..255) return null
                oct[i] = v
            }
            return ((oct[0] shl 8) or oct[1]) to ((oct[2] shl 8) or oct[3])
        }
        fun parseSide(side: String, allowIpv4Tail: Boolean): List<Int>? {
            if (side.isEmpty()) return emptyList()
            val parts = side.split(':')
            if (parts.size > 8) return null
            val out = ArrayList<Int>(parts.size + 1)
            for (idx in parts.indices) {
                val tok = parts[idx]
                if (allowIpv4Tail && idx == parts.lastIndex && tok.contains('.')) {
                    val (hi, lo) = parseIpv4Tail(tok) ?: return null
                    if (out.size + 2 > 8) return null
                    out.add(hi)
                    out.add(lo)
                } else {
                    if (out.size >= 8 || tok.isEmpty() || tok.length > 4 ||
                        !tok.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                    ) {
                        return null
                    }
                    out.add(tok.toInt(16))
                }
            }
            return out
        }
        val full = IntArray(8)
        val dbl = host.indexOf("::")
        if (dbl < 0) {
            val groups = parseSide(host, allowIpv4Tail = true) ?: return false
            if (groups.size != 8) return false
            for (i in 0 until 8) full[i] = groups[i]
        } else {
            if (host.indexOf("::", dbl + 2) >= 0) return false
            val left = parseSide(host.substring(0, dbl), allowIpv4Tail = false) ?: return false
            val right = parseSide(host.substring(dbl + 2), allowIpv4Tail = true) ?: return false
            if (left.size + right.size >= 8) return false
            for (i in left.indices) full[i] = left[i]
            for (i in right.indices) full[8 - right.size + i] = right[i]
        }
        for (i in 0 until 7) if (full[i] != 0) return false
        return full[7] == 1
    }

    fun isLoopbackHost(rawHost: String): Boolean {
        val trimmed = rawHost.trim().lowercase()
        val host = if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length >= 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        if (host.isEmpty()) return false
        if (host == "localhost") return true
        if (host.contains(':')) return isIpv6Loopback(host)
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

    fun isLoopbackListen(listen: String): Boolean {
        val trimmed = listen.trim()
        if (trimmed.isEmpty()) return false
        val host = if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1) return false
            if (close + 1 < trimmed.length && trimmed[close + 1] != ':') return false
            trimmed.substring(1, close)
        } else {
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0) return false
            val h = trimmed.substring(0, colon)
            if (h.contains(':')) return false
            h
        }
        return isLoopbackHost(host)
    }

    fun isLanExposed(tag: String, listen: String, allowLan: Boolean): Boolean =
        allowLan || tag == "lan-in" || !isLoopbackListen(listen)

    fun shouldAttachLanAuth(
        tag: String,
        listen: String,
        allowLan: Boolean,
        username: String,
        password: String,
    ): Boolean {
        if (username.isEmpty() && password.isEmpty()) return false
        return isLanExposed(tag, listen, allowLan)
    }

    fun clearStaleInboundsOnEdit(prev: AndroidHostConfig, next: AndroidHostConfig): AndroidHostConfig {
        if (next.inbounds.isEmpty() || next.inbounds != prev.inbounds) return next
        val pa = prev.android
        val na = next.android
        val inboundChanged = pa.runMode != na.runMode ||
            pa.enableLocalProxy != na.enableLocalProxy ||
            pa.localListen != na.localListen ||
            pa.enableHttp != na.enableHttp ||
            pa.httpListen != na.httpListen ||
            pa.enableSocks != na.enableSocks ||
            pa.socksListen != na.socksListen ||
            pa.allowLan != na.allowLan ||
            pa.lanUsername != na.lanUsername ||
            pa.lanPassword != na.lanPassword ||
            pa.tunMtu != na.tunMtu
        return if (inboundChanged) next.copy(inbounds = emptyList()) else next
    }

    fun selectActiveInboundTag(android: AndroidHostSection, explicitInbounds: List<HostInboundConfig>): String {
        if (explicitInbounds.isNotEmpty()) {
            val enabled = explicitInbounds.mapIndexedNotNull { idx, inb ->
                if (!inb.enabled) return@mapIndexedNotNull null
                val tp = inb.type.trim().lowercase().let { if (it == "socks") "socks5" else it }
                val tag = inb.tag.ifEmpty { "$tp-in-$idx" }
                tp to tag
            }
            if (enabled.isNotEmpty()) {
                if (android.runMode == AndroidRunMode.VPN) {
                    enabled.firstOrNull { it.first == "tun" }?.let { return it.second }
                }
                return enabled.first().second
            }
        }
        return AndroidHostConfig.selectActiveInboundTag(android)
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
            if (android.lanUsername.isNotEmpty()) put("username", android.lanUsername)
            if (includeAuthPassword && android.lanPassword.isNotEmpty()) {
                put("password", android.lanPassword)
            }
        }
    }
}
