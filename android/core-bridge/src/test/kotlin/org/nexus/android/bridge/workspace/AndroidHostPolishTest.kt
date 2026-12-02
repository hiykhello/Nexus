package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import java.io.File
import java.nio.file.Files

class AndroidHostPolishTest {
    @Test
    fun missingOrUnreadableSyncSecretsNeverStripsLanUsernameOnLanExposedInbounds() {
        val dir = Files.createTempDirectory("nexus-r2-h1").toFile()
        try {
            val storage = AndroidStoragePaths(
                filesDir = File(dir, "files"),
                cacheRootDir = File(dir, "cache"),
                noBackupDir = File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val db = NexusClientDatabase.inMemory(storage.dbFile)
            val store = AndroidHostConfigStore(storage.hostConfigFile, db, storage.syncSecretsFile)

            val lanCfg = AndroidHostConfig(
                android = AndroidHostSection(
                    runMode = AndroidRunMode.PROXY_ONLY,
                    enableLocalProxy = true,
                    localListen = "127.0.0.1:10808",
                    allowLan = true,
                    lanUsername = "lan-admin",
                    lanPassword = "super-secret-lan-password",
                ),
            )
            store.save(lanCfg)
            assertTrue(store.secretFile.isFile)

            // Simulate deleted .sync-secrets.json while lanUsername remains in SQLite host_kv.
            assertTrue(store.secretFile.delete())
            val coreFile = File(dir, "core-missing-secret.json")
            store.writeCoreHostFile(coreFile, sockets)
            val missingInbs = JSONObject(coreFile.readText(Charsets.UTF_8)).getJSONArray("inbounds")
            assertEquals(1, missingInbs.length())
            val inb0 = missingInbs.getJSONObject(0)
            assertTrue(inb0.getBoolean("allow_lan"))
            assertEquals("lan-admin", inb0.getString("username"))
            assertFalse("Password must stay absent so Core rejects incomplete credentials fail-closed", inb0.has("password"))

            // Simulate corrupt/unreadable .sync-secrets.json on non-loopback 0.0.0.0 with allowLan = false.
            val nonLoopCfg = lanCfg.copy(
                android = lanCfg.android.copy(allowLan = false, localListen = "0.0.0.0:10808"),
            )
            store.save(nonLoopCfg)
            store.secretFile.writeText("{corrupt-json", Charsets.UTF_8)
            val coreCorrupt = File(dir, "core-corrupt-secret.json")
            store.writeCoreHostFile(coreCorrupt, sockets)
            val corruptInb = JSONObject(coreCorrupt.readText(Charsets.UTF_8)).getJSONArray("inbounds").getJSONObject(0)
            assertEquals("lan-admin", corruptInb.getString("username"))
            assertFalse(corruptInb.has("password"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun uiHostEditsClearPreexistingInboundsWhileNonInboundEditsPreserveExplicitInbounds() {
        val upgraded = AndroidHostConfig.fromJson(
            """
            {
              "schema_version": 2,
              "platform": "android",
              "inbounds": [
                {"tag": "tun-in", "type": "tun", "mtu": 1400},
                {"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:10808", "allow_lan": false}
              ],
              "android": {
                "run_mode": "vpn",
                "enable_local_proxy": true,
                "local_listen": "127.0.0.1:10808",
                "tun_mtu": 1400
              }
            }
            """.trimIndent(),
        )
        assertEquals(2, upgraded.inbounds.size)

        // Editing port, VPN mode, LAN flag, or MTU clears stale saved inbounds[] so edits take effect.
        val editedPort = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(localListen = "127.0.0.1:18888", allowLan = true)),
        )
        assertTrue(editedPort.inbounds.isEmpty())
        val coreInbs = JSONObject(editedPort.toCoreJson()).getJSONArray("inbounds")
        assertEquals("127.0.0.1:18888", coreInbs.getJSONObject(1).getString("listen"))
        assertTrue(coreInbs.getJSONObject(1).getBoolean("allow_lan"))

        // Non-inbound edits (e.g., WebDAV sync checkpoint, theme preset) preserve explicit inbounds[].
        val checkpointOnly = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(lastSyncedEtag = "\"etag-9\"", themePreset = AndroidThemePreset.OBSIDIAN)),
        )
        assertEquals(2, checkpointOnly.inbounds.size)
    }

    @Test
    fun ruleExplainSelectActiveInboundTagRespectsExplicitInbounds() {
        val explicitProxy = AndroidHostConfig(
            android = AndroidHostSection(runMode = AndroidRunMode.PROXY_ONLY),
            inbounds = listOf(
                HostInboundConfig(tag = "disabled-mix", type = "mixed", enabled = false, listen = "127.0.0.1:7890"),
                HostInboundConfig(tag = "corp-mixed", type = "mixed", enabled = true, listen = "127.0.0.1:8888"),
            ),
        )
        assertEquals("corp-mixed", AndroidHostConfig.selectActiveInboundTag(explicitProxy))

        val explicitVpn = AndroidHostConfig(
            android = AndroidHostSection(runMode = AndroidRunMode.VPN),
            inbounds = listOf(
                HostInboundConfig(tag = "corp-mixed", type = "mixed", enabled = true, listen = "127.0.0.1:8888"),
                HostInboundConfig(tag = "tun-corp", type = "tun", enabled = true, mtu = 1420),
            ),
        )
        assertEquals("tun-corp", AndroidHostConfig.selectActiveInboundTag(explicitVpn))

        val unnamedSocks = AndroidHostConfig(
            android = AndroidHostSection(runMode = AndroidRunMode.PROXY_ONLY),
            inbounds = listOf(
                HostInboundConfig(tag = "", type = "socks", enabled = true, listen = "127.0.0.1:1080"),
            ),
        )
        assertEquals("socks5-in-0", AndroidHostConfig.selectActiveInboundTag(unnamedSocks))
    }

    @Test
    fun ipv6LoopbackNormalizationHandlesNonCanonicalFormsAcrossHostAndControl() {
        listOf(
            "[::1]:10808",
            "[0::1]:10808",
            "[0:0::0001]:10808",
            "[0000:0000:0000:0000:0000:0000:0000:0001]:10808",
            "[::0.0.0.1]:10808",
            "[0::0.0.0.1]:10808",
            "[0:0:0:0:0:0:0.0.0.1]:10808",
            "127.0.0.2:10808",
            "localhost:10808",
        )
            .forEach { listen ->
                assertTrue("Expected loopback: $listen", AndroidHostInbounds.isLoopbackListen(listen))
            }
        listOf(
            "[::]:10808",
            "[0::0]:10808",
            "[::2]:10808",
            "[0::0::1]:10808",
            "[::0.0.0.0]:10808",
            "[::0.0.0.2]:10808",
            "[::ffff:127.0.0.1]:10808",
            "[0:0:0:0:0:0:0:0.0.0.1]:10808",
            "[0:0:0:0:0:0::0.0.0.1]:10808",
            "[::01.0.0.1]:10808",
            "[0.0.0.1::1]:10808",
            "0.0.0.0:10808",
            "192.168.1.1:10808",
        )
            .forEach { listen ->
                assertFalse("Expected non-loopback: $listen", AndroidHostInbounds.isLoopbackListen(listen))
            }

        assertTrue(NexusControlClient.isLoopbackHttpUrl("http://[0::1]:9090"))
        assertTrue(NexusControlClient.isLoopbackHttpUrl("http://[0:0::0001]:9090"))
        assertTrue(NexusControlClient.isLoopbackHttpUrl("http://[::0.0.0.1]:9090"))
        assertFalse(NexusControlClient.isLoopbackHttpUrl("http://[::]:9090"))
        assertFalse(NexusControlClient.isLoopbackHttpUrl("http://[::ffff:127.0.0.1]:9090"))

        val nonCanonLoopCfg = AndroidHostConfig(
            android = AndroidHostSection(
                runMode = AndroidRunMode.PROXY_ONLY,
                enableLocalProxy = true,
                localListen = "[0::1]:10808",
                allowLan = false,
                lanUsername = "u",
                lanPassword = "p",
            ),
        )
        val inb = JSONObject(nonCanonLoopCfg.toCoreJson()).getJSONArray("inbounds").getJSONObject(0)
        assertFalse("[0::1] loopback must not attach LAN creds when allowLan=false", inb.has("username"))
    }
}
