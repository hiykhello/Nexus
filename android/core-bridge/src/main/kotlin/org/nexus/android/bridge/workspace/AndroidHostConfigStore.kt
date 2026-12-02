package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File

internal object AndroidHostInbounds {
    fun toJsonArray(android: AndroidHostSection, includeAuthPassword: Boolean): JSONArray {
        val arr = JSONArray()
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
        if (android.lanUsername.isNotEmpty()) {
            put("username", android.lanUsername)
            if (includeAuthPassword && android.lanPassword.isNotEmpty()) {
                put("password", android.lanPassword)
            }
        }
    }
}

class AndroidHostConfigStore(
    val file: File,
    val db: NexusClientDatabase = NexusClientDatabase.inMemory(),
    val secretFile: File = File(file.parentFile ?: File("."), ".sync-secrets.json"),
) {
    fun load(paths: RuntimeSocketPaths? = null): AndroidHostConfig {
        val rawKv = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
        val base = rawKv?.let { runCatching { AndroidHostConfig.fromJson(it) }.getOrNull() } ?: AndroidHostConfig()
        val (davPw, syncPass) = readSyncSecrets()
        val merged = base.copy(
            android = base.android.copy(
                webdavPassword = davPw,
                syncPassphrase = syncPass,
            ),
        )
        return if (paths != null) merged.boundToPaths(paths) else merged
    }

    fun save(config: AndroidHostConfig): AndroidHostConfig {
        db.setHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG, config.toJson(indentSpaces = 0, includeSecrets = false))
        writeSyncSecrets(config.android.webdavPassword, config.android.syncPassphrase)
        return config
    }

    fun writeCoreHostFile(targetFile: File, paths: RuntimeSocketPaths): File {
        val cfg = load(paths)
        SecretFileIO.atomicWriteSecret0600(targetFile, cfg.toCoreJson(indentSpaces = 2))
        return targetFile
    }

    private fun readSyncSecrets(): Pair<String, String> {
        if (!secretFile.isFile) return "" to ""
        return runCatching {
            val obj = JSONObject(secretFile.readText(Charsets.UTF_8))
            obj.optString("webdav_password", "") to obj.optString("sync_passphrase", "")
        }.getOrDefault("" to "")
    }

    private fun writeSyncSecrets(webdavPassword: String, syncPassphrase: String) {
        if (webdavPassword.isEmpty() && syncPassphrase.isEmpty()) {
            WorkspaceSyncBridge.wipeAndDelete(secretFile)
            return
        }
        val payload = JSONObject().apply {
            put("webdav_password", webdavPassword)
            put("sync_passphrase", syncPassphrase)
        }.toString(2) + "\n"
        SecretFileIO.atomicWriteSecret0600(secretFile, payload)
    }
}
