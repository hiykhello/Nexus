package org.nexus.android.bridge.model

import java.io.File

/**
 * Runtime paths inside context.noBackupFilesDir (for UDS sockets strictly below Linux's
 * 108-byte `sun_path` ceiling) paired with standardized `nexus-app/{data,logs,cache}` directories.
 */
data class RuntimeSocketPaths(
    val rootDir: File,
    val dataDir: File = rootDir,
    val logsDir: File = File(rootDir, "logs"),
    val cacheDir: File = File(rootDir, "cache"),
) {
    val protectSocket: File = File(rootDir, "p.sock")
    val controlSocket: File = File(rootDir, "c.sock")
    val dnsBridgeSocket: File = File(rootDir, "d.sock")
    val tunFdSocket: File = File(rootDir, "t.sock")
    val controlTokenFile: File = File(rootDir, "control.token")
    val runtimeDir: File = if (dataDir == rootDir) rootDir else File(dataDir, "runtime")
    val runtimeConfigFile: File = File(runtimeDir, "runtime.kdl")
    val composedConfigFile: File = File(runtimeDir, "composed.kdl")
    val rawOverrideConfigFile: File = File(runtimeDir, "raw-override.kdl")
    val composeWorkspaceFile: File = File(runtimeDir, "compose-workspace.json")
    val composeHostFile: File = File(runtimeDir, "compose-host.json")
    val secretsDir: File = File(dataDir, "secrets")
    val stateDir: File = File(dataDir, "state")
    val coreLogFile: File = File(logsDir, "core.log")

    fun validatePaths() {
        listOf(protectSocket, controlSocket, dnsBridgeSocket, tunFdSocket).forEach { file ->
            val path = file.absolutePath
            require(path.startsWith("/")) { "UDS path must be absolute: $path" }
            require(path.toByteArray(Charsets.UTF_8).size < MAX_UNIX_PATH_BYTES) {
                "UDS path exceeds Linux sun_path limit ($MAX_UNIX_PATH_BYTES): $path"
            }
        }
    }

    companion object {
        const val MAX_UNIX_PATH_BYTES = 108
    }
}

data class PrivateDnsWarning(
    val active: Boolean,
    val strictHostname: String?,
) {
    val isStrictMode: Boolean get() = active && !strictHostname.isNullOrBlank()
}

data class NetworkSnapshot(
    val interfaceName: String?,
    val mtu: Int,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val metered: Boolean,
    val privateDns: PrivateDnsWarning,
) {
    fun equivalentRoutingKey(other: NetworkSnapshot?): Boolean {
        if (other == null) return false
        return interfaceName == other.interfaceName &&
            dnsServers == other.dnsServers &&
            searchDomains == other.searchDomains &&
            metered == other.metered &&
            privateDns == other.privateDns
    }
}

/**
 * Pure host:port / IPv4 / IPv6 target endpoint parser used by connection inspection and quick rules.
 */
object EndpointParser {
    fun stripPortAndBrackets(raw: String): String {
        val t = raw.trim()
        if (t.startsWith("[")) {
            val close = t.indexOf(']')
            if (close > 1) return t.substring(1, close)
        }
        val firstColon = t.indexOf(':')
        val lastColon = t.lastIndexOf(':')
        return if (firstColon > 0 && firstColon == lastColon && t.substring(lastColon + 1).all { it.isDigit() }) {
            t.substring(0, lastColon)
        } else {
            t
        }
    }

    fun isIpv4Literal(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() in 0..255) }
    }

    fun isIpv6Literal(host: String): Boolean =
        host.contains(':') && host.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }

    /**
     * Pure-Kotlin RFC 4291 IPv6 literal parser returning 16 big-endian bytes without triggering DNS lookups.
     */
    fun parseIpv6Bytes(raw: String): ByteArray? {
        val text = raw.trim().removePrefix("[").removeSuffix("]")
        if (text.isEmpty() || !text.contains(':') || text.contains('%')) return null
        val doubleColonIdx = text.indexOf("::")
        if (doubleColonIdx >= 0 && text.indexOf("::", doubleColonIdx + 2) >= 0) return null

        fun parseGroups(segment: String): List<Int>? {
            if (segment.isEmpty()) return emptyList()
            val parts = segment.split(':')
            val groups = ArrayList<Int>(parts.size + 1)
            for (i in parts.indices) {
                val part = parts[i]
                if (part.isEmpty()) return null
                if (part.contains('.')) {
                    if (i != parts.lastIndex) return null
                    val v4 = part.split('.')
                    if (v4.size != 4) return null
                    val octets = v4.map { it.toIntOrNull() ?: return null }
                    if (octets.any { it !in 0..255 }) return null
                    groups.add((octets[0] shl 8) or octets[1])
                    groups.add((octets[2] shl 8) or octets[3])
                } else {
                    if (part.length > 4) return null
                    val v = part.toIntOrNull(16) ?: return null
                    if (v !in 0..0xFFFF) return null
                    groups.add(v)
                }
            }
            return groups
        }

        val fullGroups: List<Int> = if (doubleColonIdx >= 0) {
            val head = parseGroups(text.substring(0, doubleColonIdx)) ?: return null
            val tail = parseGroups(text.substring(doubleColonIdx + 2)) ?: return null
            val missing = 8 - head.size - tail.size
            if (missing < 1) return null
            head + List(missing) { 0 } + tail
        } else {
            val groups = parseGroups(text) ?: return null
            if (groups.size != 8) return null
            groups
        }

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((fullGroups[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (fullGroups[i] and 0xFF).toByte()
        }
        return out
    }

    /**
     * Validates a FakeIP IPv6 pool CIDR matching Core (`src/config/dns_fakeip.cpp`):
     * - Unique-local `fc00::/7` with prefix length `/7../96`, OR
     * - RFC 6666 discard prefix `100::/64` with prefix length `/64../96`,
     * and zero host bits set beyond the prefix length.
     */
    fun isValidFakeIpv6Pool(cidr: String): Boolean {
        val trimmed = cidr.trim()
        val slash = trimmed.indexOf('/')
        if (slash <= 0 || slash != trimmed.lastIndexOf('/')) return false
        val bytes = parseIpv6Bytes(trimmed.substring(0, slash)) ?: return false
        val prefix = trimmed.substring(slash + 1).toIntOrNull() ?: return false
        if (prefix > 96) return false
        val b0 = bytes[0].toInt() and 0xFF
        val isUla = prefix >= 7 && (b0 and 0xFE) == 0xFC
        val isRfc6666 = prefix >= 64 && b0 == 0x01 && (1..7).all { bytes[it].toInt() == 0 }
        if (!isUla && !isRfc6666) return false
        for (bit in prefix until 128) {
            if (((bytes[bit / 8].toInt() and 0xFF) and (0x80 ushr (bit % 8))) != 0) return false
        }
        return true
    }
}
