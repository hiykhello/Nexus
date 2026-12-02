package org.nexus.android.bridge.model

import android.content.Context
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.io.IOException
import java.nio.file.Files

data class StorageUsageBreakdown(
    val dataBytes: Long,
    val cacheBytes: Long,
    val logsBytes: Long,
) {
    val totalBytes: Long get() = dataBytes + cacheBytes + logsBytes
}

data class LegacyPathMigrationResult(
    val migratedDb: Boolean,
    val migratedSyncSecrets: Boolean,
)

/**
 * Standardized Android sandbox paths matching `docs/platform/cross-platform-os-boundaries.md` §3.6:
 * - Data: `filesDir/nexus-app/data` (SQLite WAL DB, 0600 secrets, Core state, runtime KDL)
 * - Logs: `filesDir/nexus-app/logs` (Core & app logs)
 * - Cache: `cacheDir/nexus-app` (OS-reclaimable rule-set & download cache)
 * - Runtime UDS: `noBackupFilesDir` (short `< 108B` paths for `p.sock`, `c.sock`, `d.sock`, `t.sock`)
 */
data class AndroidStoragePaths(
    val filesDir: File,
    val cacheRootDir: File,
    val noBackupDir: File,
) {
    val appFilesRoot: File = File(filesDir, APP_DIR_NAME)
    val dataDir: File = File(appFilesRoot, "data")
    val logsDir: File = File(appFilesRoot, "logs")
    val cacheDir: File = File(cacheRootDir, APP_DIR_NAME)

    val dbFile: File = File(dataDir, DEFAULT_DB_NAME)
    val secretsDir: File = File(dataDir, "secrets")
    val stateDir: File = File(dataDir, "state")
    val runtimeDir: File = File(dataDir, "runtime")
    val hostConfigFile: File = File(dataDir, "host.json")
    val syncSecretsFile: File = File(dataDir, SYNC_SECRETS_NAME)
    val coreLogFile: File = File(logsDir, "core.log")

    val legacyDbFile: File = File(filesDir, DEFAULT_DB_NAME)
    val legacySyncSecretsFile: File = File(filesDir, SYNC_SECRETS_NAME)

    fun runtimeSockets(): RuntimeSocketPaths = RuntimeSocketPaths(
        rootDir = noBackupDir,
        dataDir = dataDir,
        logsDir = logsDir,
        cacheDir = cacheDir,
    )

    fun ensureDirectories() {
        for (dir in listOf(appFilesRoot, dataDir, secretsDir, stateDir, runtimeDir, logsDir, cacheDir)) {
            refuseSymlink(dir)
            if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
                throw IOException("Failed to create directory: ${dir.absolutePath}")
            }
            refuseSymlink(dir)
        }
        SecretFileIO.restrictDir0700(dataDir)
        SecretFileIO.restrictDir0700(secretsDir)
        SecretFileIO.restrictDir0700(stateDir)
        SecretFileIO.restrictDir0700(runtimeDir)
        SecretFileIO.restrictDir0700(logsDir)
    }

    /**
     * One-time safe migration from legacy `filesDir/nexus-client.db` (and `.sync-secrets.json`)
     * into `filesDir/nexus-app/data/`. Never overwrites an existing target DB and leaves legacy
     * files intact for crash safety.
     */
    fun migrateLegacyIfNeeded(
        checkpointLegacyDb: ((File) -> Unit)? = null,
    ): LegacyPathMigrationResult {
        ensureDirectories()
        var migratedDb = false
        var migratedSecrets = false

        if (!dbFile.exists() && legacyDbFile.isFile && !isSymlink(legacyDbFile)) {
            runCatching { checkpointLegacyDb?.invoke(legacyDbFile) }
            atomicCopyFile0600(legacyDbFile, dbFile)
            val legacyWal = File("${legacyDbFile.path}-wal")
            val legacyShm = File("${legacyDbFile.path}-shm")
            if (legacyWal.isFile && legacyWal.length() > 0L && !isSymlink(legacyWal)) {
                atomicCopyFile0600(legacyWal, File("${dbFile.path}-wal"))
                if (legacyShm.isFile && !isSymlink(legacyShm)) {
                    atomicCopyFile0600(legacyShm, File("${dbFile.path}-shm"))
                }
            }
            migratedDb = true
        }

        if (!syncSecretsFile.exists() && legacySyncSecretsFile.isFile && !isSymlink(legacySyncSecretsFile)) {
            atomicCopyFile0600(legacySyncSecretsFile, syncSecretsFile)
            migratedSecrets = true
        }

        return LegacyPathMigrationResult(
            migratedDb = migratedDb,
            migratedSyncSecrets = migratedSecrets,
        )
    }

    fun computeUsage(): StorageUsageBreakdown = StorageUsageBreakdown(
        dataBytes = directorySizeBytes(dataDir),
        cacheBytes = directorySizeBytes(cacheDir),
        logsBytes = directorySizeBytes(logsDir),
    )

    /**
     * Safely clears `cacheDir/nexus-app` while enforcing the hard invariant that `cacheDir`
     * never overlaps or encloses `dataDir` and never follows symbolic links.
     */
    fun clearCache(): Long {
        refuseSymlink(cacheDir)
        val canonCache = cacheDir.canonicalFile
        val canonData = dataDir.canonicalFile
        require(canonCache != canonData && !canonData.toPath().startsWith(canonCache.toPath())) {
            "Refusing to clear cacheDir overlapping dataDir"
        }
        val before = directorySizeBytes(cacheDir)
        if (cacheDir.exists()) {
            deleteChildrenNoFollow(cacheDir)
        } else {
            cacheDir.mkdirs()
        }
        val after = directorySizeBytes(cacheDir)
        return (before - after).coerceAtLeast(0L)
    }

    companion object {
        const val APP_DIR_NAME = "nexus-app"
        const val DEFAULT_DB_NAME = "nexus-client.db"
        const val SYNC_SECRETS_NAME = ".sync-secrets.json"

        fun fromContext(context: Context): AndroidStoragePaths {
            val app = context.applicationContext ?: context
            return AndroidStoragePaths(
                filesDir = app.filesDir,
                cacheRootDir = app.cacheDir,
                noBackupDir = app.noBackupFilesDir,
            )
        }

        private fun isSymlink(file: File): Boolean =
            runCatching { Files.isSymbolicLink(file.toPath()) }.getOrDefault(false)

        private fun refuseSymlink(file: File) {
            if (isSymlink(file)) {
                throw SecurityException("Refusing symlink at ${file.absolutePath}")
            }
        }

        private fun atomicCopyFile0600(source: File, target: File) {
            refuseSymlink(source)
            refuseSymlink(target)
            val parent = target.parentFile ?: throw IOException("Missing parent for ${target.path}")
            if (!parent.exists()) parent.mkdirs()
            val tmp = File(parent, ".${target.name}.${System.nanoTime()}.tmp")
            try {
                source.inputStream().use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                SecretFileIO.restrictFile0600(tmp)
                if (!tmp.renameTo(target)) {
                    throw IOException("Atomic rename failed for ${target.name}")
                }
                SecretFileIO.restrictFile0600(target)
            } catch (t: Throwable) {
                runCatching { tmp.delete() }
                throw t
            }
        }

        private fun directorySizeBytes(root: File): Long {
            if (!root.exists() || isSymlink(root)) return 0L
            if (root.isFile) return root.length().coerceAtLeast(0L)
            var total = 0L
            val children = root.listFiles() ?: return 0L
            for (child in children) {
                if (isSymlink(child)) continue
                total += if (child.isDirectory) directorySizeBytes(child) else child.length().coerceAtLeast(0L)
            }
            return total
        }

        private fun deleteChildrenNoFollow(dir: File) {
            val children = dir.listFiles() ?: return
            for (child in children) {
                if (isSymlink(child)) {
                    child.delete()
                } else if (child.isDirectory) {
                    deleteChildrenNoFollow(child)
                    child.delete()
                } else {
                    child.delete()
                }
            }
        }
    }
}
