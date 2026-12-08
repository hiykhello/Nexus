import Foundation

/// Four curated instrument appearance presets shared across Nexus clients
/// Persisted strictly in local `NexusClientDatabase` `host_kv` (never synced, zero `UserDefaults`).
public enum NexusThemePreset: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case system = "system"
    case paper = "paper"
    case obsidian = "obsidian"
    case studioAmber = "studio_amber"

    public var id: String { rawValue }

    public var displayTitle: String {
        switch self {
        case .system: return "跟随系统"
        case .obsidian: return "深色"
        case .paper: return "浅色"
        case .studioAmber: return "琥珀"
        }
    }

    public static func fromStored(_ raw: String) -> NexusThemePreset {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "obsidian":
            return .obsidian
        case "paper":
            return .paper
        case "studio_amber":
            return .studioAmber
        default:
            return .system
        }
    }
}

/// Local SQLite `host_kv` persistence for `NexusThemePreset` (zero `UserDefaults`).
public enum ThemePreferenceStore {
    public static let hostKVKey = "ui_theme_preset"

    public static func load(from database: NexusClientDatabase) async -> NexusThemePreset {
        guard let rawJSON = try? await database.getHostKV(hostKVKey),
              let data = rawJSON.data(using: .utf8)
        else {
            return .system
        }
        if let decoded = try? JSONDecoder().decode(String.self, from: data) {
            return NexusThemePreset.fromStored(decoded)
        }
        return NexusThemePreset.fromStored(rawJSON)
    }

    public static func save(_ preset: NexusThemePreset, to database: NexusClientDatabase) async throws {
        let data = try JSONEncoder().encode(preset.rawValue)
        guard let json = String(data: data, encoding: .utf8) else {
            throw NexusDatabaseError.invalidUTF8
        }
        try await database.setHostKV(hostKVKey, value: json)
    }
}

/// Bilingual display language persisted strictly in local SQLite `host_kv` (zero `UserDefaults`).
public enum NexusAppLanguage: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case system = "system"
    case zh = "zh"
    case en = "en"

    public var id: String { rawValue }

    public var displayTitle: String {
        switch self {
        case .system: return "跟随系统"
        case .zh: return "中文"
        case .en: return "English"
        }
    }

    public var isEnglish: Bool {
        switch self {
        case .en: return true
        case .zh: return false
        case .system:
            let pref = Locale.preferredLanguages.first?.lowercased() ?? "zh"
            return !pref.hasPrefix("zh")
        }
    }

    public static func fromStored(_ raw: String) -> NexusAppLanguage {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "zh": return .zh
        case "en": return .en
        default: return .system
        }
    }
}

public enum LanguagePreferenceStore {
    public static let hostKVKey = "ui_app_language"

    public static func load(from database: NexusClientDatabase) async -> NexusAppLanguage {
        guard let rawJSON = try? await database.getHostKV(hostKVKey),
              let data = rawJSON.data(using: .utf8)
        else {
            return .system
        }
        if let decoded = try? JSONDecoder().decode(String.self, from: data) {
            return NexusAppLanguage.fromStored(decoded)
        }
        return NexusAppLanguage.fromStored(rawJSON)
    }

    public static func save(_ language: NexusAppLanguage, to database: NexusClientDatabase) async throws {
        let data = try JSONEncoder().encode(language.rawValue)
        guard let json = String(data: data, encoding: .utf8) else {
            throw NexusDatabaseError.invalidUTF8
        }
        try await database.setHostKV(hostKVKey, value: json)
    }
}

/// Five-tier latency spectrum & P50 median statistics for an outbound policy group.
public struct GroupLatencySummary: Sendable, Equatable {
    public let totalCount: Int
    public let healthyCount: Int
    public let fastCount: Int       // < 80 ms
    public let goodCount: Int       // 80...179 ms
    public let midCount: Int        // 180...349 ms
    public let slowCount: Int       // >= 350 ms
    public let timeoutCount: Int    // down / failed / error / timeout
    public let unprobedCount: Int   // unprobed / idle
    public let p50Ms: Int64?
    public let maxHealthyMs: Int64?

    public init(
        totalCount: Int = 0,
        healthyCount: Int = 0,
        fastCount: Int = 0,
        goodCount: Int = 0,
        midCount: Int = 0,
        slowCount: Int = 0,
        timeoutCount: Int = 0,
        unprobedCount: Int = 0,
        p50Ms: Int64? = nil,
        maxHealthyMs: Int64? = nil
    ) {
        self.totalCount = totalCount
        self.healthyCount = healthyCount
        self.fastCount = fastCount
        self.goodCount = goodCount
        self.midCount = midCount
        self.slowCount = slowCount
        self.timeoutCount = timeoutCount
        self.unprobedCount = unprobedCount
        self.p50Ms = p50Ms
        self.maxHealthyMs = maxHealthyMs
    }

    public static func effectiveLatency(_ member: OutboundMemberSnapshot) -> Int64? {
        let lower = member.state.lowercased()
        if member.breakerOpen || lower == "down" || lower == "failed" || lower == "error" || lower == "timeout" || lower == "unreachable" {
            return nil
        }
        if let ewma = member.ewmaMs, ewma >= 0 { return ewma }
        return member.latencyMs >= 0 ? member.latencyMs : nil
    }

    public static func compute(members: [OutboundMemberSnapshot]) -> GroupLatencySummary {
        var healthy: [Int64] = []
        healthy.reserveCapacity(members.count)
        var fast = 0, good = 0, mid = 0, slow = 0, timeout = 0, unprobed = 0

        for member in members {
            let lower = member.state.lowercased()
            if member.breakerOpen || lower == "down" || lower == "failed" || lower == "error" || lower == "timeout" || lower == "unreachable" {
                timeout += 1
                continue
            }
            guard let ms = effectiveLatency(member) else {
                unprobed += 1
                continue
            }
            healthy.append(ms)
            if ms < 80 { fast += 1 }
            else if ms < 180 { good += 1 }
            else if ms < 350 { mid += 1 }
            else { slow += 1 }
        }

        healthy.sort()
        let p50: Int64?
        if healthy.isEmpty {
            p50 = nil
        } else {
            let midIdx = healthy.count / 2
            if healthy.count % 2 == 1 {
                p50 = healthy[midIdx]
            } else {
                p50 = (healthy[midIdx - 1] + healthy[midIdx]) / 2
            }
        }

        return GroupLatencySummary(
            totalCount: members.count,
            healthyCount: healthy.count,
            fastCount: fast,
            goodCount: good,
            midCount: mid,
            slowCount: slow,
            timeoutCount: timeout,
            unprobedCount: unprobed,
            p50Ms: p50,
            maxHealthyMs: healthy.last
        )
    }

    /// Proportional ratio (`0.08...1.0`) for relative-latency meter background behind healthy node cards.
    public func relativeRatio(for latencyMs: Int64?) -> Double? {
        guard let ms = latencyMs, ms >= 0, let maxMs = maxHealthyMs, maxMs > 0 else {
            return nil
        }
        let raw = Double(ms) / Double(maxMs)
        return min(1.0, max(0.08, raw))
    }
}

/// Onset marker placed on the live throughput sparkline when user changes mode/node or reloads.
public struct SparklineOnsetMarker: Sendable, Equatable, Identifiable {
    public let id: UInt64
    public var sampleIndex: Int
    public let label: String

    public init(id: UInt64, sampleIndex: Int, label: String) {
        self.id = id
        self.sampleIndex = sampleIndex
        self.label = label
    }
}

/// Sliding-window tracker keeping throughput onset markers aligned with 1Hz sample history.
public struct SparklineOnsetTracker: Sendable, Equatable {
    public let capacity: Int
    public private(set) var markers: [SparklineOnsetMarker]
    private var nextID: UInt64

    public init(capacity: Int = 24) {
        self.capacity = max(2, capacity)
        self.markers = []
        self.nextID = 1
    }

    public mutating func shiftLeft() {
        var next: [SparklineOnsetMarker] = []
        next.reserveCapacity(markers.count)
        for var marker in markers {
            marker.sampleIndex -= 1
            if marker.sampleIndex >= 0 {
                next.append(marker)
            }
        }
        markers = next
    }

    public mutating func record(label: String, at sampleIndex: Int? = nil) {
        let clamped = min(capacity - 1, max(0, sampleIndex ?? (capacity - 1)))
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let compactLabel = trimmed.isEmpty ? "切换" : String(trimmed.prefix(12))
        markers.removeAll { $0.sampleIndex == clamped }
        markers.append(SparklineOnsetMarker(id: nextID, sampleIndex: clamped, label: compactLabel))
        nextID &+= 1
        if markers.count > 6 {
            markers.removeFirst(markers.count - 6)
        }
    }

    public mutating func clear() {
        markers.removeAll(keepingCapacity: true)
    }
}
