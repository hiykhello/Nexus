import Foundation

/// Layer 4 ephemeral local telemetry & crash-sentinel models (NEVER synced; persisted in SQLite).
public struct OutboundTelemetryEntry: Codable, Sendable, Equatable {
    public var latencyMs: Int64
    public var lastTestedMs: Int64
    public var uploadBytes: Int64
    public var downloadBytes: Int64

    enum CodingKeys: String, CodingKey {
        case latencyMs = "latency_ms"
        case lastTestedMs = "last_tested_ms"
        case uploadBytes = "upload_bytes"
        case downloadBytes = "download_bytes"
    }

    public init(latencyMs: Int64 = -1, lastTestedMs: Int64 = 0, uploadBytes: Int64 = 0, downloadBytes: Int64 = 0) {
        self.latencyMs = latencyMs
        self.lastTestedMs = lastTestedMs
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.latencyMs = try c.decodeIfPresent(Int64.self, forKey: .latencyMs) ?? -1
        self.lastTestedMs = try c.decodeIfPresent(Int64.self, forKey: .lastTestedMs) ?? 0
        self.uploadBytes = try c.decodeIfPresent(Int64.self, forKey: .uploadBytes) ?? 0
        self.downloadBytes = try c.decodeIfPresent(Int64.self, forKey: .downloadBytes) ?? 0
    }
}

public struct TelemetryDocument: Codable, Sendable, Equatable {
    public var activeProfileId: String
    public var outboundMode: String
    public var unreadUnexpectedCrash: Bool
    public var lastCrashTimestampMs: Int64
    public var lastCrashReason: String
    public var outbounds: [String: OutboundTelemetryEntry]

    enum CodingKeys: String, CodingKey {
        case outbounds, profiles
        case activeProfileId = "active_profile_id"
        case outboundMode = "outbound_mode"
        case unreadUnexpectedCrash = "unread_unexpected_crash"
        case lastCrashTimestampMs = "last_crash_timestamp_ms"
        case lastCrashReason = "last_crash_reason"
    }

    public init(
        activeProfileId: String = "",
        outboundMode: String = "rule",
        unreadUnexpectedCrash: Bool = false,
        lastCrashTimestampMs: Int64 = 0,
        lastCrashReason: String = "",
        outbounds: [String: OutboundTelemetryEntry] = [:]
    ) {
        self.activeProfileId = activeProfileId
        self.outboundMode = outboundMode
        self.unreadUnexpectedCrash = unreadUnexpectedCrash
        self.lastCrashTimestampMs = lastCrashTimestampMs
        self.lastCrashReason = lastCrashReason
        self.outbounds = outbounds
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.activeProfileId = try c.decodeIfPresent(String.self, forKey: .activeProfileId) ?? ""
        let rawMode = try c.decodeIfPresent(String.self, forKey: .outboundMode) ?? "rule"
        self.outboundMode = ["rule", "global", "direct"].contains(rawMode) ? rawMode : "rule"
        self.unreadUnexpectedCrash = try c.decodeIfPresent(Bool.self, forKey: .unreadUnexpectedCrash) ?? false
        self.lastCrashTimestampMs = try c.decodeIfPresent(Int64.self, forKey: .lastCrashTimestampMs) ?? 0
        self.lastCrashReason = try c.decodeIfPresent(String.self, forKey: .lastCrashReason) ?? ""
        if let v2 = try c.decodeIfPresent([String: OutboundTelemetryEntry].self, forKey: .outbounds) {
            self.outbounds = v2
        } else {
            self.outbounds = try c.decodeIfPresent([String: OutboundTelemetryEntry].self, forKey: .profiles) ?? [:]
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(activeProfileId, forKey: .activeProfileId)
        try c.encode(outboundMode, forKey: .outboundMode)
        try c.encode(unreadUnexpectedCrash, forKey: .unreadUnexpectedCrash)
        try c.encode(lastCrashTimestampMs, forKey: .lastCrashTimestampMs)
        try c.encode(lastCrashReason, forKey: .lastCrashReason)
        try c.encode(outbounds, forKey: .outbounds)
    }
}

public actor TelemetryStore {
    public nonisolated let database: NexusClientDatabase

    public init(rootDirectory: URL, database: NexusClientDatabase? = nil) {
        self.database = database ?? NexusClientDatabase(rootDirectory: rootDirectory)
    }

    public init(database: NexusClientDatabase) {
        self.database = database
    }

    public func load() async -> TelemetryDocument {
        (try? await database.loadTelemetry()) ?? TelemetryDocument()
    }

    @discardableResult
    public func save(_ doc: TelemetryDocument) async throws -> TelemetryDocument {
        try await database.saveTelemetry(doc)
        return doc
    }

    @discardableResult
    public func setOutboundMode(_ mode: String) async throws -> TelemetryDocument {
        var doc = await load()
        doc.outboundMode = ["rule", "global", "direct"].contains(mode) ? mode : "rule"
        return try await save(doc)
    }

    @discardableResult
    public func recordUnexpectedCrash(reason: String, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) async throws -> TelemetryDocument {
        var doc = await load()
        doc.unreadUnexpectedCrash = true
        doc.lastCrashTimestampMs = nowMs
        doc.lastCrashReason = String(reason.prefix(256))
        return try await save(doc)
    }

    @discardableResult
    public func clearUnexpectedCrash() async throws -> TelemetryDocument {
        var doc = await load()
        guard doc.unreadUnexpectedCrash else { return doc }
        doc.unreadUnexpectedCrash = false
        return try await save(doc)
    }

    @discardableResult
    public func updateLatency(outboundId: String, latencyMs: Int64, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) async throws -> TelemetryDocument {
        try await database.updateNodeLatency(outboundId: outboundId, latencyMs: latencyMs, testedAt: nowMs)
        return await load()
    }

    public func recordTrafficDelta(bucketHour: Int64, outboundId: String, uploadBytes: Int64, downloadBytes: Int64) async throws {
        try await database.recordTrafficDelta(bucketHour: bucketHour, outboundId: outboundId, uploadBytes: uploadBytes, downloadBytes: downloadBytes)
    }

    public func queryTrafficLedger(sinceHour: Int64 = 0, outboundId: String? = nil) async throws -> [TrafficLedgerRecord] {
        try await database.queryTrafficLedger(sinceHour: sinceHour, outboundId: outboundId)
    }
}
