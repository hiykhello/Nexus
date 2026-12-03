import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Process-wide per-canonical-path mutex registry ensuring consistent lock ordering
/// (`in-process lock -> flock(LOCK_EX) -> SQLite BEGIN IMMEDIATE`) across concurrent
/// `NexusClientDatabase` handles targeting the same SQLite database file.
private final class DatabasePathLockRegistry: @unchecked Sendable {
    static let shared = DatabasePathLockRegistry()

    private let tableLock = NSLock()
    private var locks: [String: NSLock] = [:]

    func lock(for canonicalKey: String) -> NSLock {
        tableLock.lock()
        defer { tableLock.unlock() }
        if let existing = locks[canonicalKey] {
            return existing
        }
        let created = NSLock()
        locks[canonicalKey] = created
        return created
    }
}

/// Cross-handle and cross-process exclusive lock spanning Keychain reference validation,
/// SQLite `BEGIN IMMEDIATE` commit, and post-commit Keychain retirement for a single DB.
internal enum NexusDatabaseVaultLock {
    static func withExclusiveLock<T>(
        forDatabaseURL dbURL: URL,
        _ body: () throws -> T
    ) throws -> T {
        let parent = dbURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let canonicalParent = parent.resolvingSymlinksInPath().standardizedFileURL
        let canonicalKey = canonicalParent.appendingPathComponent(dbURL.lastPathComponent).path
        let lockFileURL = canonicalParent.appendingPathComponent(".\(dbURL.lastPathComponent).lock")

        let inProcessLock = DatabasePathLockRegistry.shared.lock(for: canonicalKey)
        inProcessLock.lock()
        defer { inProcessLock.unlock() }

        #if canImport(Darwin)
        let fd = Darwin.open(
            lockFileURL.path,
            O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o600)
        )
        guard fd >= 0 else {
            throw NexusDatabaseError.sqlite(code: errno, message: "failed to open database vault lockfile")
        }
        defer { _ = Darwin.close(fd) }
        _ = Darwin.fchmod(fd, mode_t(0o600))
        while true {
            if Darwin.flock(fd, LOCK_EX) == 0 { break }
            if errno == EINTR { continue }
            throw NexusDatabaseError.sqlite(code: errno, message: "failed to acquire database vault flock")
        }
        defer {
            while Darwin.flock(fd, LOCK_UN) != 0 && errno == EINTR {}
        }
        return try body()
        #elseif canImport(Glibc)
        let fd = Glibc.open(
            lockFileURL.path,
            O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o600)
        )
        guard fd >= 0 else {
            throw NexusDatabaseError.sqlite(code: errno, message: "failed to open database vault lockfile")
        }
        defer { _ = Glibc.close(fd) }
        _ = Glibc.fchmod(fd, mode_t(0o600))
        while true {
            if Glibc.flock(fd, LOCK_EX) == 0 { break }
            if errno == EINTR { continue }
            throw NexusDatabaseError.sqlite(code: errno, message: "failed to acquire database vault flock")
        }
        defer {
            while Glibc.flock(fd, LOCK_UN) != 0 && errno == EINTR {}
        }
        return try body()
        #else
        return try body()
        #endif
    }
}
