package org.nexus.android.bridge.model

import java.net.URLDecoder
import java.util.Base64

enum class OutboundScheme(val kdlType: String) {
    VLESS("vless"),
    TROJAN("trojan"),
    ANYTLS("anytls"),
    HYSTERIA2("hysteria2"),
    TUIC("tuic"),
    SNELL("snell"),
    SHADOWSOCKS("shadowsocks"),
    SHADOWTLS("shadowtls"),
    SSH("ssh"),
    NAIVE("naive"),
    HTTP_CONNECT("http-connect"),
    TOR("tor"),
}

data class ParsedOutbound(
    val scheme: OutboundScheme,
    val tag: String,
    val host: String,
    val port: Int,
    val secret: String,
    val username: String = "",
    val method: String = "",
    val sni: String = "",
    val fingerprint: String = "",
    val certificateSha256: String = "",
    val flow: String = "",
    val realityPublicKey: String = "",
    val realityShortId: String = "",
    val transport: String = "",
    val path: String = "",
    val hostHeader: String = "",
    val xhttpMode: String = "",
    val snellVersion: Int = 0,
    val snellMode: String = "",
    val snellUserkey: String = "",
    val obfs: String = "",
    val obfsHost: String = "",
    val strictTls13: Boolean = true,
    val congestionControl: String = "",
    val udpRelayMode: String = "",
    val privateKeyFile: String = "",
    val protocolName: String = "",
    val httpVersion: String = "",
    val padding: Boolean = false,
    val udp: Boolean = false,
)

/**
 * Parses standard proxy share URIs (vless://, trojan://, anytls://, hy2://, tuic://, snell://, ss://, ssh://).
 */
object ShareLinkParser {
    fun parse(rawUri: String): Result<ParsedOutbound> = runCatching {
        val trimmed = rawUri.trim()
        val sep = trimmed.indexOf("://")
        require(sep > 0) { "Missing URI scheme" }
        val schemeStr = trimmed.substring(0, sep).lowercase()
        var naiveProto = ""
        val scheme = when (schemeStr) {
            "vless" -> OutboundScheme.VLESS
            "trojan" -> OutboundScheme.TROJAN
            "anytls" -> OutboundScheme.ANYTLS
            "hy2", "hysteria2" -> OutboundScheme.HYSTERIA2
            "tuic" -> OutboundScheme.TUIC
            "snell" -> OutboundScheme.SNELL
            "ss" -> OutboundScheme.SHADOWSOCKS
            "shadowtls", "stls" -> OutboundScheme.SHADOWTLS
            "ssh" -> OutboundScheme.SSH
            "tor" -> OutboundScheme.TOR
            "naive+https", "naive+h2" -> {
                naiveProto = "h2"
                OutboundScheme.NAIVE
            }
            "naive+quic", "naive+h3" -> {
                naiveProto = "h3"
                OutboundScheme.NAIVE
            }
            "https" -> OutboundScheme.HTTP_CONNECT
            else -> error("Unsupported URI scheme: $schemeStr")
        }

        var rest = trimmed.substring(sep + 3)
        val fragment = rest.indexOf('#').let { idx ->
            if (idx >= 0) {
                val frag = decodePercent(rest.substring(idx + 1))
                rest = rest.substring(0, idx)
                frag
            } else ""
        }
        val query = rest.indexOf('?').let { idx ->
            if (idx >= 0) {
                val q = parseQuery(rest.substring(idx + 1))
                rest = rest.substring(0, idx)
                q
            } else emptyMap()
        }

        val at = rest.lastIndexOf('@')
        val allowAnonymous = scheme == OutboundScheme.HTTP_CONNECT || scheme == OutboundScheme.TOR
        val userinfo: String
        val host: String
        val port: Int
        if (at > 0) {
            userinfo = decodePercent(rest.substring(0, at))
            val hp = splitHostPort(rest.substring(at + 1).substringBefore('/'))
            host = hp.first
            port = hp.second
        } else {
            require(allowAnonymous) { "Missing userinfo@host:port" }
            userinfo = ""
            val rawHp = rest.substringBefore('/')
            if (rawHp.isEmpty() && scheme == OutboundScheme.TOR) {
                host = "127.0.0.1"
                port = 9050
            } else {
                val hp = splitHostPort(rawHp)
                host = hp.first
                port = hp.second
            }
        }
        val tag = sanitizeTag(fragment, "$schemeStr-$host")

        if (scheme == OutboundScheme.SHADOWSOCKS) {
            val decoded = if (userinfo.contains(':')) userinfo else decodeBase64Url(userinfo)
            val colon = decoded.indexOf(':')
            require(colon > 0 && colon + 1 < decoded.length) { "Invalid ss:// method:key" }
            return@runCatching ParsedOutbound(
                scheme = scheme,
                tag = tag,
                host = host,
                port = port,
                secret = decoded.substring(colon + 1),
                method = decoded.substring(0, colon),
            )
        }

        if (!allowAnonymous) require(userinfo.isNotEmpty()) { "Empty credential in share URI" }
        var username = ""
        var secret = userinfo
        if ((scheme == OutboundScheme.TUIC || scheme == OutboundScheme.NAIVE) && userinfo.contains(':')) {
            val colon = userinfo.indexOf(':')
            username = userinfo.substring(0, colon)
            secret = userinfo.substring(colon + 1)
            require(username.isNotEmpty() && secret.isNotEmpty()) { "Invalid user:password credential" }
        } else if (scheme == OutboundScheme.NAIVE) {
            error("naive:// requires user:password")
        } else if (scheme == OutboundScheme.SSH || scheme == OutboundScheme.HTTP_CONNECT) {
            if (userinfo.isNotEmpty()) {
                if (userinfo.contains(':')) {
                    val colon = userinfo.indexOf(':')
                    username = userinfo.substring(0, colon)
                    secret = userinfo.substring(colon + 1)
                } else {
                    username = userinfo
                    secret = ""
                }
                if (scheme == OutboundScheme.SSH) require(username.isNotEmpty()) { "Invalid ssh:// username" }
            }
        }
        val rawTransport = query["type"].orEmpty().lowercase()
        val transport = when (rawTransport) {
            "ws", "websocket" -> "websocket"
            "httpupgrade" -> "httpupgrade"
            "grpc" -> "grpc"
            "xhttp", "splithttp" -> "xhttp"
            else -> rawTransport
        }
        val certPin = query["host-key-sha256"] ?: query["host_key_sha256"]
            ?: query["certificate-sha256"] ?: query["pinSHA256"] ?: query["pcs"] ?: ""
        val snellVer = if (scheme == OutboundScheme.SNELL) {
            when (val rawVer = query["version"] ?: query["v"] ?: "") {
                "", "5" -> 5
                "4" -> 4
                "6" -> 6
                else -> error("Unsupported snell version: $rawVer")
            }
        } else 0
        val snellMode = if (scheme == OutboundScheme.SNELL) query["mode"].orEmpty() else ""
        val snellUserkey = if (scheme == OutboundScheme.SNELL) (query["userkey"] ?: query["user-key"]).orEmpty() else ""
        val strictTls13 = if (scheme == OutboundScheme.SHADOWTLS) {
            val st = (query["strict-tls13"] ?: query["strict_tls13"] ?: "").lowercase()
            st != "0" && st != "false" && st != "off"
        } else true
        // Reject untrusted filesystem paths from share URIs (prevents arbitrary local file disclosure via ssh://).
        val privateKeyFile = ""
        val cipher = if (scheme == OutboundScheme.SSH) query["cipher"].orEmpty() else ""
        val padRaw = query["padding"]?.lowercase().orEmpty()
        val paddingEnabled = if (scheme == OutboundScheme.NAIVE) {
            padRaw != "0" && padRaw != "false" && padRaw != "off"
        } else false
        var httpVer = ""
        var enableUdp = false
        if (scheme == OutboundScheme.HTTP_CONNECT) {
            val hv = (query["http-version"] ?: query["ver"] ?: "").lowercase()
            httpVer = when {
                hv == "h3" || hv == "3" || query["h3"] == "1" || query["h3"] == "true" -> "h3"
                hv == "h2" || hv == "2" || query["h2"] == "1" || query["h2"] == "true" -> "h2"
                hv == "h1" || hv == "1.1" -> "h1"
                else -> "auto"
            }
            enableUdp = (query["udp"] == "1" || query["udp"] == "true") && httpVer == "h3"
        }
        ParsedOutbound(
            scheme = scheme,
            tag = tag,
            host = host,
            port = port,
            secret = secret,
            username = username,
            method = cipher,
            sni = query["sni"].orEmpty().ifEmpty { query["peer"].orEmpty().ifEmpty { host } },
            fingerprint = query["fp"].orEmpty(),
            certificateSha256 = certPin,
            flow = query["flow"].orEmpty(),
            realityPublicKey = query["pbk"].orEmpty(),
            realityShortId = query["sid"].orEmpty(),
            transport = transport,
            path = query["path"] ?: query["serviceName"] ?: query["service-name"].orEmpty(),
            hostHeader = query["host"] ?: query["authority"].orEmpty(),
            xhttpMode = query["mode"].orEmpty(),
            snellVersion = if (scheme == OutboundScheme.SNELL) snellVer else 0,
            snellMode = snellMode,
            snellUserkey = snellUserkey,
            obfs = query["obfs"] ?: query["obfs-mode"].orEmpty(),
            obfsHost = query["obfs-host"] ?: query["obfs_host"].orEmpty(),
            strictTls13 = strictTls13,
            congestionControl = query["congestion_control"] ?: query["cc"].orEmpty(),
            udpRelayMode = query["udp_relay_mode"].orEmpty(),
            privateKeyFile = privateKeyFile,
            protocolName = naiveProto,
            httpVersion = httpVer,
            padding = paddingEnabled,
            udp = enableUdp,
        )
    }

    private fun decodePercent(s: String): String = URLDecoder.decode(s.replace("+", "%2B"), Charsets.UTF_8.name())

    private fun decodeBase64Url(s: String): String {
        val norm = s.replace('-', '+').replace('_', '/').let {
            it + "=".repeat((4 - it.length % 4) % 4)
        }
        return String(Base64.getDecoder().decode(norm), Charsets.UTF_8)
    }

    private fun parseQuery(q: String): Map<String, String> = q.split('&')
        .mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx <= 0) null else decodePercent(part.substring(0, idx)) to decodePercent(part.substring(idx + 1))
        }
        .toMap()

    private fun splitHostPort(hp: String): Pair<String, Int> {
        val isBracketed = hp.startsWith("[")
        val (host, portStr) = if (isBracketed) {
            val end = hp.indexOf(']')
            require(end > 1 && end + 2 <= hp.length && hp[end + 1] == ':') { "Invalid IPv6 host:port" }
            hp.substring(1, end) to hp.substring(end + 2)
        } else {
            val colon = hp.lastIndexOf(':')
            require(colon > 0) { "Missing server port" }
            hp.substring(0, colon) to hp.substring(colon + 1)
        }
        require(host.isNotEmpty() && host.length <= 253) { "Invalid server host" }
        for (ch in host) {
            val valid = ch.isLetterOrDigit() || ch == '.' || ch == '-' || ch == '_' || (isBracketed && (ch == ':' || ch == '%'))
            require(valid) { "Invalid character in server host" }
        }
        val port = portStr.toIntOrNull()
        require(port != null && port in 1..65535) { "Invalid server port: $portStr" }
        return host to port
    }

    private fun filterTagChars(raw: String): String = raw
        .map { if (it.isLetterOrDigit() || it == '-' || it == '_') it else if (it == ' ' || it == '.' || it == '+') '-' else '\u0000' }
        .filter { it != '\u0000' }
        .joinToString("")
        .trimStart('-')
        .take(48)

    private fun sanitizeTag(raw: String, fallback: String): String =
        filterTagChars(raw).ifEmpty { filterTagChars(fallback).ifEmpty { "node" } }
}
