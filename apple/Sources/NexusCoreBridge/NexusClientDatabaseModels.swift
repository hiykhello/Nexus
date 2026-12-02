import Foundation
import SQLite3

public enum NexusDatabaseError: Error, LocalizedError, Equatable, Sendable {
    case sqlite(code: Int32, message: String)
    case unsupportedSchemaVersion(Int32)
    case corruptSchema(String)
    case invalidUTF8
    case encodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .sqlite(let code, let message):
            return "SQLite error (\(code)): \(message)"
        case .unsupportedSchemaVersion(let version):
            return "Unsupported database schema version: \(version)"
        case .corruptSchema(let detail):
            return "Corrupt or incomplete database schema: \(detail)"
        case .invalidUTF8:
            return "Failed to convert database payload to UTF-8"
        case .encodingFailed(let detail):
            return "Database payload encoding failed: \(detail)"
        }
    }
}

/// Fast index-only outbound summary read from `outbounds` without touching `outbound_payloads`.
public struct OutboundSummaryRecord: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let tag: String
    public let name: String
    public let subscriptionId: String
    public let kind: WorkspaceOutboundKind
    public let protocolName: String
    public let server: String
    public let port: Int
    public let detourTarget: String
    public let detourBroken: Bool
    public let sortOrder: Int
    public let pinned: Bool
    public let updatedAt: Int64

    public init(
        id: String,
        tag: String = "",
        name: String,
        subscriptionId: String = "",
        kind: WorkspaceOutboundKind = .protocol,
        protocolName: String = "",
        server: String = "",
        port: Int = 0,
        detourTarget: String = "",
        detourBroken: Bool = false,
        sortOrder: Int = 0,
        pinned: Bool = false,
        updatedAt: Int64 = 0
    ) {
        self.id = id
        self.tag = tag
        self.name = name
        self.subscriptionId = subscriptionId
        self.kind = kind
        self.protocolName = protocolName
        self.server = server
        self.port = port
        self.detourTarget = detourTarget
        self.detourBroken = detourBroken
        self.sortOrder = sortOrder
        self.pinned = pinned
        self.updatedAt = updatedAt
    }
}

/// Per-outbound probe telemetry persisted in `node_telemetry` (`outbound_id`).
public struct NodeTelemetryRecord: Codable, Sendable, Equatable, Identifiable {
    public var id: String { outboundId }
    public let outboundId: String
    public let latencyMs: Int64
    public let ewmaMs: Int64
    public let statusCode: Int
    public let state: String
    public let testedAt: Int64

    public init(
        outboundId: String,
        latencyMs: Int64 = -1,
        ewmaMs: Int64 = -1,
        statusCode: Int = 0,
        state: String = "",
        testedAt: Int64 = 0
    ) {
        self.outboundId = outboundId
        self.latencyMs = latencyMs
        self.ewmaMs = ewmaMs
        self.statusCode = statusCode
        self.state = state
        self.testedAt = testedAt
    }
}

/// Hourly traffic aggregate persisted in `traffic_ledger` (`outbound_id`).
public struct TrafficLedgerRecord: Codable, Sendable, Equatable {
    public let bucketHour: Int64
    public let outboundId: String
    public let uploadBytes: Int64
    public let downloadBytes: Int64

    public init(bucketHour: Int64, outboundId: String, uploadBytes: Int64, downloadBytes: Int64) {
        self.bucketHour = bucketHour
        self.outboundId = outboundId
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
    }
}

internal struct TelemetryMetaState: Codable, Sendable, Equatable {
    var activeProfileId: String
    var outboundMode: String
    var unreadUnexpectedCrash: Bool
    var lastCrashTimestampMs: Int64
    var lastCrashReason: String

    enum CodingKeys: String, CodingKey {
        case activeProfileId = "active_profile_id"
        case outboundMode = "outbound_mode"
        case unreadUnexpectedCrash = "unread_unexpected_crash"
        case lastCrashTimestampMs = "last_crash_timestamp_ms"
        case lastCrashReason = "last_crash_reason"
    }

    init(
        activeProfileId: String = "",
        outboundMode: String = "rule",
        unreadUnexpectedCrash: Bool = false,
        lastCrashTimestampMs: Int64 = 0,
        lastCrashReason: String = ""
    ) {
        self.activeProfileId = activeProfileId
        self.outboundMode = outboundMode
        self.unreadUnexpectedCrash = unreadUnexpectedCrash
        self.lastCrashTimestampMs = lastCrashTimestampMs
        self.lastCrashReason = lastCrashReason
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.activeProfileId = try c.decodeIfPresent(String.self, forKey: .activeProfileId) ?? ""
        let rawMode = try c.decodeIfPresent(String.self, forKey: .outboundMode) ?? "rule"
        self.outboundMode = ["rule", "global", "direct"].contains(rawMode) ? rawMode : "rule"
        self.unreadUnexpectedCrash = try c.decodeIfPresent(Bool.self, forKey: .unreadUnexpectedCrash) ?? false
        self.lastCrashTimestampMs = try c.decodeIfPresent(Int64.self, forKey: .lastCrashTimestampMs) ?? 0
        self.lastCrashReason = try c.decodeIfPresent(String.self, forKey: .lastCrashReason) ?? ""
    }
}

/// Owns a raw `sqlite3*` handle; exclusively accessed while isolated to `NexusClientDatabase`
/// except during final teardown (`deinit`) after all references to the owning actor are released.
internal final class SQLiteHandleBox: @unchecked Sendable {
    var pointer: OpaquePointer?

    init(pointer: OpaquePointer? = nil) {
        self.pointer = pointer
    }

    func close() {
        if let ptr = pointer {
            sqlite3_close_v2(ptr)
            pointer = nil
        }
    }

    deinit {
        close()
    }
}

/// Canonical cross-platform SQLite Schema v2 DDL (`user_version = 2`).
internal enum SQLiteSchemaV2 {
    static let pragmasSQL = """
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA temp_store = MEMORY;
    PRAGMA mmap_size = 0;
    PRAGMA cache_size = -2000;
    """

    static let tablesDDL = """
    CREATE TABLE IF NOT EXISTS subscriptions (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'node_list',
        url TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        default_detour_target TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS outbounds (
        id TEXT PRIMARY KEY,
        tag TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        subscription_id TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'protocol',
        protocol TEXT NOT NULL DEFAULT '',
        server TEXT NOT NULL DEFAULT '',
        port INTEGER NOT NULL DEFAULT 0,
        detour_target TEXT NOT NULL DEFAULT '',
        detour_broken INTEGER NOT NULL DEFAULT 0,
        pinned INTEGER NOT NULL DEFAULT 0,
        sort_order INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_outbounds_sub_sort ON outbounds(subscription_id, sort_order);
    CREATE INDEX IF NOT EXISTS idx_outbounds_kind ON outbounds(kind);
    CREATE INDEX IF NOT EXISTS idx_outbounds_protocol ON outbounds(protocol);
    CREATE INDEX IF NOT EXISTS idx_outbounds_pinned ON outbounds(pinned);
    CREATE TABLE IF NOT EXISTS outbound_payloads (
        outbound_id TEXT PRIMARY KEY REFERENCES outbounds(id) ON DELETE CASCADE,
        payload_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS groups (
        id TEXT PRIMARY KEY,
        tag TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        mode TEXT NOT NULL DEFAULT 'selector',
        subscription_id TEXT NOT NULL DEFAULT '',
        selected_target TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS routing_schemes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        source_subscription_id TEXT NOT NULL DEFAULT '',
        default_target TEXT NOT NULL DEFAULT 'grp_proxy',
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS raw_configs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        subscription_id TEXT NOT NULL DEFAULT '',
        untrusted INTEGER NOT NULL DEFAULT 0,
        sort_order INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS workspace_meta (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS node_telemetry (
        outbound_id TEXT PRIMARY KEY,
        latency_ms INTEGER NOT NULL DEFAULT -1,
        ewma_ms INTEGER NOT NULL DEFAULT -1,
        status_code INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT '',
        tested_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS traffic_ledger (
        bucket_hour INTEGER NOT NULL,
        outbound_id TEXT NOT NULL,
        upload_bytes INTEGER NOT NULL DEFAULT 0,
        download_bytes INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (bucket_hour, outbound_id)
    );
    CREATE TABLE IF NOT EXISTS host_kv (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
    );
    """

    static let requiredColumnsByTable: [(table: String, columns: [String])] = [
        ("subscriptions", ["id", "name", "kind", "url", "enabled", "default_detour_target", "sort_order", "payload_json", "updated_at"]),
        ("outbounds", ["id", "tag", "name", "subscription_id", "kind", "protocol", "server", "port", "detour_target", "detour_broken", "pinned", "sort_order", "updated_at"]),
        ("outbound_payloads", ["outbound_id", "payload_json"]),
        ("groups", ["id", "tag", "name", "mode", "subscription_id", "selected_target", "sort_order", "payload_json", "updated_at"]),
        ("routing_schemes", ["id", "name", "source_subscription_id", "default_target", "sort_order", "payload_json", "updated_at"]),
        ("raw_configs", ["id", "name", "subscription_id", "untrusted", "sort_order", "payload_json", "updated_at"]),
        ("workspace_meta", ["key", "value_json"]),
        ("node_telemetry", ["outbound_id", "latency_ms", "ewma_ms", "status_code", "state", "tested_at"]),
        ("traffic_ledger", ["bucket_hour", "outbound_id", "upload_bytes", "download_bytes"]),
        ("host_kv", ["key", "value_json"]),
    ]

    static let requiredTables: [String] = requiredColumnsByTable.map { $0.table }

    static let freshInstallSQL = tablesDDL + "\nPRAGMA user_version = 2;\n"
}
