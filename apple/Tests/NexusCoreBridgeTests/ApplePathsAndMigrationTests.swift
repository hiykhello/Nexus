import Foundation
import XCTest
@testable import NexusCoreBridge

/// Verifies standardized macOS vs iOS path isolation, fail-closed path override validation,
/// one-time legacy macOS DB migration, storage accounting, and iOS NE scale fuse.
final class ApplePathsAndMigrationTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-paths-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testMacOSAndIOSStandardizedPathIsolationAndScaleFuse() throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }

        let macPaths = AppleStoragePaths.resolve(
            platform: .desktopMacOS,
            isSandboxed: false,
            homeDirectory: home,
            appBundleURL: home.appendingPathComponent("Nexus.app", isDirectory: true)
        )
        XCTAssertEqual(macPaths.platform, .desktopMacOS)
        XCTAssertTrue(macPaths.supportsPathOverrides)
        XCTAssertTrue(macPaths.dataDir.path.hasSuffix("/Library/Application Support/NexusDesktop"))
        XCTAssertTrue(macPaths.cacheDir.path.hasSuffix("/Library/Caches/NexusDesktop"))
        XCTAssertTrue(macPaths.logDir.path.hasSuffix("/Library/Logs/NexusDesktop"))
        XCTAssertTrue(macPaths.coreBinaryPath?.hasSuffix("/Nexus.app/Contents/Helpers/nexus") == true)
        XCTAssertEqual(macPaths.controlSocketPath, AppleStoragePaths.macOSControlSocketPath)

        // Sandboxed macOS disables path overrides.
        let sandboxMac = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: true, homeDirectory: home)
        XCTAssertFalse(sandboxMac.supportsPathOverrides)

        // iOS uses App Group container (`data/`, `cache/`, `logs/`, `c.sock`), statically linked in-process Core (`coreBinaryPath == nil`).
        let iosPaths = AppleStoragePaths.resolve(
            platform: .iOS,
            isSandboxed: true,
            homeDirectory: home
        )
        XCTAssertEqual(iosPaths.platform, .iOS)
        XCTAssertFalse(iosPaths.supportsPathOverrides)
        XCTAssertNil(iosPaths.coreBinaryPath)
        XCTAssertTrue(iosPaths.dataDir.path.hasSuffix("/data"))
        XCTAssertTrue(iosPaths.cacheDir.path.hasSuffix("/cache"))
        XCTAssertTrue(iosPaths.logDir.path.hasSuffix("/logs"))

        // iOS NE 50 MiB scale fuse: default 512, clamped [64, 1024]; macOS default 2048.
        let iosHost = AppleHostConfig(platform: .iOS)
        XCTAssertEqual(iosHost.maxEmittedOutbounds, 512)
        let iosOver = AppleHostConfig(platform: .iOS, maxEmittedOutbounds: 4096)
        XCTAssertEqual(iosOver.maxEmittedOutbounds, 1024)
        let iosUnder = AppleHostConfig(platform: .iOS, maxEmittedOutbounds: 10)
        XCTAssertEqual(iosUnder.maxEmittedOutbounds, 64)
        let macHost = AppleHostConfig(platform: .desktopMacOS)
        XCTAssertEqual(macHost.maxEmittedOutbounds, 2048)

        let neLaunch = PacketTunnelLaunchConfig(maxEmittedOutbounds: 9999)
        XCTAssertEqual(neLaunch.maxEmittedOutbounds, 1024)
        let neHost = neLaunch.makeHostConfig(platform: .iOS)
        XCTAssertEqual(neHost.maxEmittedOutbounds, 1024)
        XCTAssertTrue(neHost.controlSocket.hasSuffix("c.sock"))
    }

    func testFailClosedPathOverrideValidationAndBootstrapPersistence() throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let baseMac = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: false, homeDirectory: root)
        let baseSandbox = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: true, homeDirectory: root)
        let baseIOS = AppleStoragePaths.resolve(platform: .iOS, isSandboxed: true, homeDirectory: root)

        // Non-empty overrides rejected in sandbox and on iOS.
        let simpleOverride = ApplePathOverrides(dataDir: root.appendingPathComponent("custom-data").path)
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            simpleOverride, platform: .desktopMacOS, isSandboxed: true, defaultPaths: baseSandbox
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            simpleOverride, platform: .iOS, isSandboxed: true, defaultPaths: baseIOS
        ))

        // Relative paths and NUL bytes rejected.
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: "relative/dir"), platform: .desktopMacOS, isSandboxed: false, defaultPaths: baseMac
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(cacheDir: "/tmp/bad\0path"), platform: .desktopMacOS, isSandboxed: false, defaultPaths: baseMac
        ))

        // Hazardous cache_dir covering data_dir rejected.
        let sameDir = root.appendingPathComponent("same").path
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: sameDir, cacheDir: sameDir),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: root.appendingPathComponent("parent/data").path, cacheDir: root.appendingPathComponent("parent").path),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))

        // Non-executable core binary rejected; executable 0755 accepted.
        let fakeCore = root.appendingPathComponent("nexus-bin")
        try Data("#!/bin/sh\n".utf8).write(to: fakeCore)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: fakeCore.path)
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(coreBinaryPath: fakeCore.path),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))

        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeCore.path)
        let validOverrides = ApplePathOverrides(
            coreBinaryPath: fakeCore.path,
            dataDir: root.appendingPathComponent("d").path,
            cacheDir: root.appendingPathComponent("c").path,
            logDir: root.appendingPathComponent("l").path
        )
        try AppleStoragePaths.validateOverrides(
            validOverrides,
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        )
        let validated = AppleStoragePaths.resolve(
            platform: .desktopMacOS,
            overrides: validOverrides,
            isSandboxed: false,
            homeDirectory: root
        )
        XCTAssertEqual(validated.dataDir.path, root.appendingPathComponent("d").path)
        XCTAssertEqual(validated.coreBinaryPath, fakeCore.path)

        // Bootstrap paths.json persistence (0600).
        let cfgDir = root.appendingPathComponent("bootstrap", isDirectory: true)
        try AppleStoragePaths.saveOverrides(
            validOverrides,
            to: cfgDir,
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        )
        let reloaded = AppleStoragePaths.loadOverrides(from: cfgDir)
        XCTAssertEqual(reloaded, validOverrides)
    }

    func testOneTimeLegacyMacOSDatabaseMigrationAndSafeClearCache() throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }

        let legacyDir = home.appendingPathComponent("Library/Application Support/Nexus", isDirectory: true)
        let legacySecrets = legacyDir.appendingPathComponent("secrets", isDirectory: true)
        try FileManager.default.createDirectory(at: legacySecrets, withIntermediateDirectories: true)
        let legacyDB = legacyDir.appendingPathComponent("nexus-client.db")
        try Data("legacy-db-bytes".utf8).write(to: legacyDB)
        try Data("secret-material".utf8).write(to: legacySecrets.appendingPathComponent("a.secret"))

        let resolved = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: false, homeDirectory: home)
        let migratedFirst = try AppleStoragePaths.migrateLegacyMacOSDatabaseIfNeeded(
            targetDataDir: resolved.dataDir,
            legacyDataDir: legacyDir
        )
        XCTAssertTrue(migratedFirst)
        XCTAssertTrue(FileManager.default.fileExists(atPath: resolved.databaseURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: resolved.secretsDir.appendingPathComponent("a.secret").path))
        // Legacy DB must remain untouched as a safe backup.
        XCTAssertTrue(FileManager.default.fileExists(atPath: legacyDB.path))

        // Second call is a no-op once target exists.
        let migratedSecond = try AppleStoragePaths.migrateLegacyMacOSDatabaseIfNeeded(
            targetDataDir: resolved.dataDir,
            legacyDataDir: legacyDir
        )
        XCTAssertFalse(migratedSecond)

        // Storage usage & safe cache clearing.
        try FileManager.default.createDirectory(at: resolved.cacheDir, withIntermediateDirectories: true)
        try Data(repeating: 0xAA, count: 4096).write(to: resolved.cacheDir.appendingPathComponent("ruleset.cache"))
        let usageBefore = AppleStoragePaths.computeStorageBreakdown(paths: resolved)
        XCTAssertGreaterThanOrEqual(usageBefore.cacheBytes, 4096)
        XCTAssertGreaterThan(usageBefore.dataBytes, 0)

        let freedBytes = try AppleStoragePaths.clearCacheDirectory(paths: resolved)
        XCTAssertGreaterThanOrEqual(freedBytes, 4096)
        let usageAfter = AppleStoragePaths.computeStorageBreakdown(paths: resolved)
        XCTAssertEqual(usageAfter.cacheBytes, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: resolved.databaseURL.path))
    }
}
