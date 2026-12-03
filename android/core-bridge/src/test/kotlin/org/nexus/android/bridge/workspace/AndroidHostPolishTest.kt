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
                ),
                inbounds = listOf(
                    HostInboundConfig(
                        tag = "lan-mixed",
                        type = "mixed",
                        enabled = true,
                        listen = "127.0.0.1:10808",
                        allowLan = true,
                        username = "lan-admin",
                        password = "super-secret-lan-password",
                    ),
                ),
            )
            store.save(lanCfg)
            assertTrue(store.secretFile.isFile)

            // Simulate deleted .sync-secrets.json while explicit inbound username remains in SQLite host_kv.
            assertTrue(store.secretFile.delete())
            val coreFile = File(dir, "core-missing-secret.json")
            store.writeCoreHostFile(coreFile, sockets)
            val missingInbs = JSONObject(coreFile.readText(Charsets.UTF_8)).getJSONArray("inbounds")
            assertEquals(1, missingInbs.length())
            val inb0 = missingInbs.getJSONObject(0)
            assertTrue(inb0.getBoolean("allow_lan"))
            assertEquals("lan-admin", inb0.getString("username"))
            assertFalse("Password must stay absent so Core rejects incomplete credentials fail-closed", inb0.has("password"))

            // Simulate corrupt/unreadable .sync-secrets.json on non-loopback 0.0.0.0 explicit inbound.
            val nonLoopCfg = lanCfg.copy(
                inbounds = listOf(
                    lanCfg.inbounds.single().copy(allowLan = false, listen = "0.0.0.0:10808"),
                ),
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
    fun uiHostEditsReconcileOnlyAffectedInboundsAndPreserveExplicitAuthenticatedLan() {
        val upgraded = AndroidHostConfig.fromJson(
            """
            {
              "schema_version": 2,
              "platform": "android",
              "inbounds": [
                {"tag": "tun-in", "type": "tun", "mtu": 1400},
                {"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:10808", "allow_lan": false},
                {"tag": "lan-mixed", "type": "mixed", "listen": "0.0.0.0:10888", "allow_lan": true, "username": "lan-user", "password": "lan-secret"}
              ],
              "android": {
                "run_mode": "vpn",
                "enable_local_proxy": true,
                "local_listen": "127.0.0.1:10808",
                "allow_lan": true,
                "tun_mtu": 1400
              }
            }
            """.trimIndent(),
        )
        assertEquals(3, upgraded.inbounds.size)

        // P4A-H1: Changing ONLY tunMtu updates tun-in MTU without wiping or unauthenticating lan-mixed.
        val editedMtu = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(tunMtu = 1500)),
        )
        assertEquals(3, editedMtu.inbounds.size)
        assertEquals(1500, editedMtu.inbounds.first { it.tag == "tun-in" }.mtu)
        val preservedLan = editedMtu.inbounds.first { it.tag == "lan-mixed" }
        assertTrue(preservedLan.allowLan)
        assertEquals("lan-user", preservedLan.username)
        assertEquals("lan-secret", preservedLan.password)

        // Editing localListen & allowLan updates only local-mixed while preserving tun-in and lan-mixed.
        val editedPort = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(localListen = "127.0.0.1:18888", allowLan = false)),
        )
        assertEquals(3, editedPort.inbounds.size)
        val coreInbs = JSONObject(editedPort.toCoreJson()).getJSONArray("inbounds")
        assertEquals(3, coreInbs.length())
        assertEquals("127.0.0.1:18888", coreInbs.getJSONObject(1).getString("listen"))
        assertFalse(coreInbs.getJSONObject(1).getBoolean("allow_lan"))
        assertEquals("lan-mixed", coreInbs.getJSONObject(2).getString("tag"))
        assertTrue(coreInbs.getJSONObject(2).getBoolean("allow_lan"))
        assertEquals("lan-user", coreInbs.getJSONObject(2).getString("username"))
        assertEquals("lan-secret", coreInbs.getJSONObject(2).getString("password"))

        // Enabling SOCKS5 adds local-socks without touching lan-mixed or exposing unauthenticated LAN.
        val editedSocks = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(enableSocks = true, socksListen = "127.0.0.1:10806")),
        )
        assertEquals(4, editedSocks.inbounds.size)
        val addedSocks = editedSocks.inbounds.first { it.tag == "local-socks" }
        assertEquals("socks5", addedSocks.type)
        assertEquals("127.0.0.1:10806", addedSocks.listen)
        assertFalse("New managed inbound must not expose unauthenticated LAN when explicit auth LAN exists", addedSocks.allowLan)
        assertEquals("lan-secret", editedSocks.inbounds.first { it.tag == "lan-mixed" }.password)

        // Switching to PROXY_ONLY disables tun-in without touching lan-mixed.
        val proxyOnly = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(runMode = AndroidRunMode.PROXY_ONLY)),
        )
        assertFalse(proxyOnly.inbounds.first { it.tag == "tun-in" }.enabled)
        assertTrue(proxyOnly.inbounds.first { it.tag == "lan-mixed" }.enabled)
        assertEquals("lan-secret", proxyOnly.inbounds.first { it.tag == "lan-mixed" }.password)

        // Non-inbound edits (e.g., WebDAV sync checkpoint, theme preset) preserve explicit inbounds[].
        val checkpointOnly = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(android = upgraded.android.copy(lastSyncedEtag = "\"etag-9\"", themePreset = AndroidThemePreset.OBSIDIAN)),
        )
        assertEquals(upgraded.inbounds, checkpointOnly.inbounds)

        // Zero-legacy per-inbound credential strictness: global lanUsername/lanPassword never migrates onto explicit inbounds[].
        val toggledAllowLan = AndroidHostConfig.clearStaleInboundsOnEdit(
            upgraded,
            upgraded.copy(
                android = upgraded.android.copy(
                    allowLan = true,
                    localListen = "0.0.0.0:10808",
                    lanUsername = "legacy-global-user",
                    lanPassword = "legacy-global-pass",
                ),
            ),
        )
        val localMixedAfter = toggledAllowLan.inbounds.first { it.tag == "local-mixed" }
        assertEquals("", localMixedAfter.username)
        assertEquals("", localMixedAfter.password)
        assertEquals("lan-secret", toggledAllowLan.inbounds.first { it.tag == "lan-mixed" }.password)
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
            "[::0.0.0.1]:bad",
            "[::1]:bad",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:080",
            "[::1]",
            "[::1]trailing",
            "[127.0.0.1]:10808",
            "[localhost]:10808",
            "127.0.0.1:bad",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "localhost:bad",
            "127.0.0.1",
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
