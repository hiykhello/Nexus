package org.nexus.android.bridge.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.workspace.AndroidHostConfig
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class AndroidStoragePathsTest {
    @Test
    fun standardizesDataLogsCacheAndMigratesLegacyFilesOnce() {
        val root = Files.createTempDirectory("nexus-paths-test").toFile()
        try {
            val filesDir = File(root, "files").apply { mkdirs() }
            val cacheRoot = File(root, "cache").apply { mkdirs() }
            val noBackup = File(root, "no_backup").apply { mkdirs() }
            val paths = AndroidStoragePaths(filesDir, cacheRoot, noBackup)

            assertEquals(File(filesDir, "nexus-app/data"), paths.dataDir)
            assertEquals(File(filesDir, "nexus-app/logs"), paths.logsDir)
            assertEquals(File(cacheRoot, "nexus-app"), paths.cacheDir)
            assertEquals(File(filesDir, "nexus-app/data/nexus-client.db"), paths.dbFile)
            assertEquals(File(filesDir, "nexus-app/logs/core.log"), paths.coreLogFile)

            // Seed legacy v1 files directly in filesDir/
            paths.legacyDbFile.writeText("legacy-sqlite-data", Charsets.UTF_8)
            paths.legacySyncSecretsFile.writeText("""{"sync_passphrase":"p"}""", Charsets.UTF_8)

            var checkpointCalled = false
            val first = paths.migrateLegacyIfNeeded { f ->
                assertEquals(paths.legacyDbFile, f)
                checkpointCalled = true
            }
            assertTrue(checkpointCalled)
            assertTrue(first.migratedDb)
            assertTrue(first.migratedSyncSecrets)
            assertTrue(paths.dbFile.isFile)
            assertTrue(paths.syncSecretsFile.isFile)
            assertEquals("legacy-sqlite-data", paths.dbFile.readText(Charsets.UTF_8))
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(paths.dbFile.toPath()))
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(paths.syncSecretsFile.toPath()))

            // Second call is idempotent no-op
            val second = paths.migrateLegacyIfNeeded()
            assertFalse(second.migratedDb)
            assertFalse(second.migratedSyncSecrets)

            // Runtime sockets keep short UDS paths in noBackupDir while config/logs point to standardized dirs
            val sockets = paths.runtimeSockets()
            sockets.validatePaths()
            assertEquals(noBackup, sockets.rootDir)
            assertEquals(paths.runtimeDir, sockets.runtimeDir)
            assertEquals(paths.coreLogFile, sockets.coreLogFile)

            // HostConfig binding injects standardized core log file path
            val boundHost = AndroidHostConfig().boundToPaths(sockets)
            assertEquals(paths.coreLogFile.absolutePath, boundHost.common.logFile)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun computeUsageAndClearCacheNeverTouchDataOrLogsAndRejectOverlap() {
        val root = Files.createTempDirectory("nexus-cache-test").toFile()
        try {
            val filesDir = File(root, "files").apply { mkdirs() }
            val cacheRoot = File(root, "cache").apply { mkdirs() }
            val noBackup = File(root, "no_backup").apply { mkdirs() }
            val paths = AndroidStoragePaths(filesDir, cacheRoot, noBackup)
            paths.ensureDirectories()

            File(paths.dataDir, "state.bin").writeBytes(ByteArray(100))
            File(paths.logsDir, "core.log").writeBytes(ByteArray(50))
            File(paths.cacheDir, "geosite.srs").writeBytes(ByteArray(256))

            val before = paths.computeUsage()
            assertEquals(100L, before.dataBytes)
            assertEquals(50L, before.logsBytes)
            assertEquals(256L, before.cacheBytes)
            assertEquals(406L, before.totalBytes)

            val freed = paths.clearCache()
            assertEquals(256L, freed)
            val after = paths.computeUsage()
            assertEquals(100L, after.dataBytes)
            assertEquals(50L, after.logsBytes)
            assertEquals(0L, after.cacheBytes)
            assertTrue(File(paths.dataDir, "state.bin").isFile)

            // Overlap guard: cacheDir == filesDir (enclosing dataDir) MUST throw
            val overlapping = AndroidStoragePaths(filesDir = filesDir, cacheRootDir = filesDir, noBackupDir = noBackup)
            assertThrows(IllegalArgumentException::class.java) {
                overlapping.clearCache()
            }
        } finally {
            root.deleteRecursively()
        }
    }
}
