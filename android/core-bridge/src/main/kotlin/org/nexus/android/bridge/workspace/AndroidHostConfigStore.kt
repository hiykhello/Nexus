package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File

private data class StoredHostSecrets(
    val webdavPassword: String = "",
    val syncPassphrase: String = "",
    val lanPassword: String = "",
    val inboundPasswords: Map<String, String> = emptyMap(),
)

class AndroidHostConfigStore(
    val file: File,
    val db: NexusClientDatabase = NexusClientDatabase.inMemory(),
    val secretFile: File = File(file.parentFile ?: File("."), ".sync-secrets.json"),
) {
    fun load(paths: RuntimeSocketPaths? = null): AndroidHostConfig {
        val rawKv = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
        val base = rawKv?.let { runCatching { AndroidHostConfig.fromJson(it) }.getOrNull() } ?: AndroidHostConfig()
        val secrets = readSyncSecrets()
        val hydratedInbounds = if (secrets.inboundPasswords.isNotEmpty() && base.inbounds.isNotEmpty()) {
            base.inbounds.mapIndexed { idx, inb ->
                val key = inb.tag.ifEmpty { "#$idx" }
                val pw = secrets.inboundPasswords[key]
                if (!pw.isNullOrEmpty()) inb.copy(password = pw) else inb
            }
        } else {
            base.inbounds
        }
        val merged = base.copy(
            android = base.android.copy(
                webdavPassword = secrets.webdavPassword,
                syncPassphrase = secrets.syncPassphrase,
                lanPassword = secrets.lanPassword.ifEmpty { base.android.lanPassword },
            ),
            inbounds = hydratedInbounds,
        )
        return if (paths != null) merged.boundToPaths(paths) else merged
    }

    fun save(config: AndroidHostConfig): AndroidHostConfig {
        db.setHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG, config.toJson(indentSpaces = 0, includeSecrets = false))
        val inboundPasswords = buildMap {
            config.inbounds.forEachIndexed { idx, inb ->
                if (inb.password.isNotEmpty()) put(inb.tag.ifEmpty { "#$idx" }, inb.password)
            }
        }
        writeSyncSecrets(
            StoredHostSecrets(
                webdavPassword = config.android.webdavPassword,
                syncPassphrase = config.android.syncPassphrase,
                lanPassword = config.android.lanPassword,
                inboundPasswords = inboundPasswords,
            ),
        )
        return config
    }

    fun writeCoreHostFile(targetFile: File, paths: RuntimeSocketPaths): File {
        writeCoreHostFileWithConfig(targetFile, paths)
        return targetFile
    }

    fun writeCoreHostFileWithConfig(targetFile: File, paths: RuntimeSocketPaths): AndroidHostConfig {
        val cfg = load(paths)
        SecretFileIO.atomicWriteSecret0600(targetFile, cfg.toCoreJson(indentSpaces = 2))
        return cfg
    }

    private fun readSyncSecrets(): StoredHostSecrets {
        if (!secretFile.isFile) return StoredHostSecrets()
        return runCatching {
            val obj = JSONObject(secretFile.readText(Charsets.UTF_8))
            val inbMap = buildMap {
                obj.optJSONObject("inbound_passwords")?.let { m ->
                    val keys = m.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val v = m.optString(k, "")
                        if (v.isNotEmpty()) put(k, v)
                    }
                }
            }
            StoredHostSecrets(
                webdavPassword = obj.optString("webdav_password", ""),
                syncPassphrase = obj.optString("sync_passphrase", ""),
                lanPassword = obj.optString("lan_password", ""),
                inboundPasswords = inbMap,
            )
        }.getOrDefault(StoredHostSecrets())
    }

    private fun writeSyncSecrets(secrets: StoredHostSecrets) {
        if (secrets.webdavPassword.isEmpty() &&
            secrets.syncPassphrase.isEmpty() &&
            secrets.lanPassword.isEmpty() &&
            secrets.inboundPasswords.isEmpty()
        ) {
            WorkspaceSyncBridge.wipeAndDelete(secretFile)
            return
        }
        val payload = JSONObject().apply {
            put("webdav_password", secrets.webdavPassword)
            put("sync_passphrase", secrets.syncPassphrase)
            put("lan_password", secrets.lanPassword)
            if (secrets.inboundPasswords.isNotEmpty()) {
                put("inbound_passwords", JSONObject(secrets.inboundPasswords))
            }
        }.toString(2) + "\n"
        SecretFileIO.atomicWriteSecret0600(secretFile, payload)
    }
}
