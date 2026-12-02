import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum WorkspaceStoreError: Error, LocalizedError, Equatable, Sendable {
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .ioFailed(let detail): return "Workspace storage I/O failed: \(detail)"
        }
    }
}

/// Swift 6 actor managing Layer 1 canonical Workspace v2 persistence backed by `NexusClientDatabase`
/// (`nexus-client.db`, SQLite 3 WAL, `user_version = 2`).
public actor WorkspaceStore {
    public nonisolated let rootDirectory: URL
    public nonisolated let database: NexusClientDatabase
    private var loadTask: Task<WorkspaceDocument, Error>?

    public init(
        rootDirectory: URL,
        database: NexusClientDatabase? = nil
    ) {
        self.rootDirectory = rootDirectory
        self.database = database ?? NexusClientDatabase(rootDirectory: rootDirectory)
    }

    public func loadOrInit() async throws -> WorkspaceDocument {
        if let inflight = loadTask {
            return try await inflight.value
        }
        let db = database
        let task = Task<WorkspaceDocument, Error> {
            if let stored = try await db.loadWorkspace() {
                return stored
            }
            let initial = WorkspaceDocument(
                schemaVersion: WorkspaceDocument.currentSchemaVersion,
                revision: 1,
                updatedAtMs: Self.nowEpochMs(),
                groups: [WorkspaceGroup.canonicalProxy()],
                routingSchemes: WorkspaceDocument.defaultRoutingSchemes()
            )
            return try await db.saveWorkspaceIfEmpty(initial)
        }
        loadTask = task
        defer { if loadTask == task { loadTask = nil } }
        return try await task.value
    }

    @discardableResult
    public func save(_ doc: WorkspaceDocument, bumpRevision: Bool = true) async throws -> WorkspaceDocument {
        loadTask = nil
        var persisted = doc
        persisted.schemaVersion = WorkspaceDocument.currentSchemaVersion
        persisted.revision = bumpRevision ? max(1, doc.revision + 1) : max(1, doc.revision)
        persisted.updatedAtMs = Self.nowEpochMs()
        try await database.saveWorkspace(persisted)
        return persisted
    }

    public func listOutboundSummaries(
        subscriptionId: String? = nil,
        kind: WorkspaceOutboundKind? = nil
    ) async throws -> [OutboundSummaryRecord] {
        try await database.listOutboundSummaries(subscriptionId: subscriptionId, kind: kind)
    }

    public func updateGroupSelectedTarget(groupIdOrTag: String, selectedTarget: String) async throws {
        try await database.updateGroupSelectedTarget(groupIdOrTag: groupIdOrTag, selectedTarget: selectedTarget)
    }

    public func shrinkMemory() async throws {
        try await database.shrinkMemory()
    }

    public static func newOutboundID(existing: Set<String> = []) -> String {
        WorkspaceTagGenerator.makeFreshV2ID(prefix: "ob_", existing: existing)
    }

    public static func newGroupID(existing: Set<String> = []) -> String {
        WorkspaceTagGenerator.makeFreshV2ID(prefix: "grp_", existing: existing)
    }

    public static func newRoutingSchemeID(existing: Set<String> = []) -> String {
        WorkspaceTagGenerator.makeFreshV2ID(prefix: "rs_", existing: existing)
    }

    public static func newRawConfigID(existing: Set<String> = []) -> String {
        WorkspaceTagGenerator.makeFreshV2ID(prefix: "raw_", existing: existing)
    }

    public static func newSubscriptionID(existing: Set<String> = []) -> String {
        WorkspaceTagGenerator.makeFreshV2ID(prefix: "sub_", existing: existing)
    }

    public static func sanitizeID(_ raw: String) -> String {
        var out = ""
        for ch in raw.lowercased() {
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_") {
                out.append(ch)
            } else if ch == " " || ch == "." || ch == "/" {
                out.append("-")
            }
        }
        let trimmed = String(out.drop(while: { $0 == "-" }).prefix(48))
        return trimmed.isEmpty ? "item" : trimmed
    }

    public static func makeUniqueID(_ base: String, existing: Set<String>) -> String {
        let clean = sanitizeID(base)
        var candidate = clean
        var suffix = 2
        while existing.contains(candidate) {
            candidate = "\(clean)-\(suffix)"
            suffix += 1
        }
        return candidate
    }

    /// Atomic POSIX `0600` write with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` and `F_FULLFSYNC` on Darwin.
    public static func atomicWrite0600(data: Data, to destination: URL) throws {
        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)

        #if canImport(Darwin)
        let tmpName = ".\(destination.lastPathComponent).tmp.\(UUID().uuidString)"
        let tmpURL = parent.appendingPathComponent(tmpName)
        let tmpPath = tmpURL.path
        let destPath = destination.path

        let fd = Darwin.open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else {
            throw WorkspaceStoreError.ioFailed("open(\(tmpName)) errno=\(errno)")
        }
        var closed = false
        defer {
            if !closed { _ = Darwin.close(fd) }
        }
        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            _ = Darwin.unlink(tmpPath)
            throw WorkspaceStoreError.ioFailed("fchmod errno=\(errno)")
        }
        if !data.isEmpty {
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else {
                        _ = Darwin.unlink(tmpPath)
                        throw WorkspaceStoreError.ioFailed("write errno=\(errno)")
                    }
                    written += n
                }
            }
        }
        _ = Darwin.fcntl(fd, F_FULLFSYNC)
        let closeRC = Darwin.close(fd)
        closed = true
        guard closeRC == 0 else {
            _ = Darwin.unlink(tmpPath)
            throw WorkspaceStoreError.ioFailed("close errno=\(errno)")
        }
        guard Darwin.rename(tmpPath, destPath) == 0 else {
            _ = Darwin.unlink(tmpPath)
            throw WorkspaceStoreError.ioFailed("rename errno=\(errno)")
        }
        #else
        try data.write(to: destination, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        #endif
    }

    private static func nowEpochMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }
}
