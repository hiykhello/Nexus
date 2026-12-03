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
        return try await database.saveWorkspaceReturningPersisted(persisted)
    }

    public func listOutboundSummaries(
        subscriptionId: String? = nil,
        kind: WorkspaceOutboundKind? = nil
    ) async throws -> [OutboundSummaryRecord] {
        try await database.listOutboundSummaries(subscriptionId: subscriptionId, kind: kind)
    }

    @discardableResult
    public func updateGroupSelectedTarget(
        groupIdOrTag: String,
        selectedTarget: String,
        expectedConfigMode: String? = nil
    ) async throws -> Bool {
        try await database.updateGroupSelectedTarget(
            groupIdOrTag: groupIdOrTag,
            selectedTarget: selectedTarget,
            expectedConfigMode: expectedConfigMode
        )
    }

    public static func rawConfigSelectionsKey(for rawConfigId: String) -> String {
        "raw_config_selections:\(rawConfigId)"
    }

    @discardableResult
    public func updateRawConfigGroupSelection(
        rawConfigId: String,
        groupTag: String,
        memberTag: String,
        expectedConfigMode: String? = nil
    ) async throws -> Bool {
        try await database.updateRawConfigGroupSelection(
            rawConfigId: rawConfigId,
            groupTag: groupTag,
            memberTag: memberTag,
            expectedConfigMode: expectedConfigMode
        )
    }

    public func loadRawConfigGroupSelections(rawConfigId: String) async throws -> [String: String] {
        guard let raw = try await database.getHostKV(Self.rawConfigSelectionsKey(for: rawConfigId)) else {
            return [:]
        }
        guard let data = raw.data(using: .utf8) else {
            throw NexusDatabaseError.invalidUTF8
        }
        return try JSONDecoder().decode([String: String].self, from: data)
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

public struct ClientStorageSnapshot: Sendable, Equatable {
    public let workspace: WorkspaceDocument
    public let hostConfig: AppleHostConfig
    public let telemetry: TelemetryDocument

    public init(workspace: WorkspaceDocument, hostConfig: AppleHostConfig, telemetry: TelemetryDocument) {
        self.workspace = workspace
        self.hostConfig = hostConfig
        self.telemetry = telemetry
    }
}

public enum ClientStorageLoadOutcome: Sendable, Equatable {
    case ready(ClientStorageSnapshot)
    case blocked(message: String)

    public var isBlocked: Bool {
        if case .blocked = self { return true }
        return false
    }

    public var storageErrorMessage: String? {
        if case .blocked(let message) = self { return message }
        return nil
    }
}

/// Fail-closed startup loader that surfaces DB schema/version errors instead of swallowing them.
public enum ClientStorageGuard {
    public static func loadOrBlock(
        rootDirectory: URL,
        database: NexusClientDatabase,
        defaultPlatform: AppleHostPlatform
    ) async -> ClientStorageLoadOutcome {
        let wsStore = WorkspaceStore(rootDirectory: rootDirectory, database: database)
        let hostStore = HostConfigStore(rootDirectory: rootDirectory, database: database)
        do {
            let workspace = try await wsStore.loadOrInit()
            let hostConfig = try await hostStore.loadOrInit(defaultPlatform: defaultPlatform)
            let telemetry = try await database.loadTelemetry()
            return .ready(ClientStorageSnapshot(workspace: workspace, hostConfig: hostConfig, telemetry: telemetry))
        } catch {
            return .blocked(message: formatBlockedMessage(error))
        }
    }

    public static func formatBlockedMessage(_ error: Error) -> String {
        if let dbError = error as? NexusDatabaseError {
            switch dbError {
            case .unsupportedSchemaVersion(let ver):
                return "数据版本不兼容（v\(ver)，需 v\(NexusClientDatabase.schemaVersion)），已禁止写入"
            case .corruptSchema:
                return "本地数据损坏或不完整，已禁止写入"
            case .sqlite, .invalidUTF8, .encodingFailed:
                return "本地存储异常，已禁止写入"
            }
        }
        return "本地存储加载失败：\(NexusDisplayCopy.friendlyErrorMessage(error))，已禁止写入"
    }

    public static func formatBlockedWriteMessage(_ storageError: String) -> String {
        let trimmed = storageError.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "存储已锁定，禁止写入" : "存储已锁定：\(trimmed)"
    }
}
