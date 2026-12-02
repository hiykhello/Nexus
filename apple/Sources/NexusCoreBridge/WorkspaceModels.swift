import Foundation

public enum WorkspaceSchemaError: Error, LocalizedError, Equatable, Sendable {
    case missingSchemaVersion
    case invalidSchemaVersionType
    case unsupportedSchemaVersion(Int)
    case invalidJSON

    public var errorDescription: String? {
        switch self {
        case .missingSchemaVersion: return "Missing required integer workspace schema_version"
        case .invalidSchemaVersionType: return "Invalid workspace schema_version type (expected integer 2)"
        case .unsupportedSchemaVersion(let v): return "Unsupported workspace schema_version: \(v)"
        case .invalidJSON: return "Invalid UTF-8 JSON workspace payload"
        }
    }
}

/// Leaf physical dialer kind matching `src/provider/workspace_types.cppm::WorkspaceOutbound`.
public enum WorkspaceOutboundKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case `protocol` = "protocol"
    case customKdl = "custom_kdl"

    public static func fromWire(_ raw: String) -> WorkspaceOutboundKind {
        let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return normalized == "custom_kdl" ? .customKdl : .protocol
    }

    public var badgeTitle: String {
        switch self {
        case .protocol: return "节点"
        case .customKdl: return "自定义"
        }
    }
}

/// 1. Leaf physical dialer (`outbounds[]`) with immutable Core `tag` and native leaf-only `detour_target`.
public struct WorkspaceOutbound: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var tag: String
    public var name: String
    public var subscriptionId: String
    public var kind: WorkspaceOutboundKind
    public var node: WorkspaceNodeConfig
    public var customKdl: String
    public var detourTarget: String
    public var detourBroken: Bool
    public var pinned: Bool
    public var sortOrder: Int

    enum CodingKeys: String, CodingKey {
        case id, tag, name, kind, node, pinned
        case subscriptionId = "subscription_id"
        case customKdl = "custom_kdl"
        case detourTarget = "detour_target"
        case detourBroken = "detour_broken"
        case sortOrder = "sort_order"
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? id : trimmed
    }

    public init(
        id: String,
        tag: String = "",
        name: String = "",
        subscriptionId: String = "",
        kind: WorkspaceOutboundKind = .protocol,
        node: WorkspaceNodeConfig = WorkspaceNodeConfig(),
        customKdl: String = "",
        detourTarget: String = "",
        detourBroken: Bool = false,
        pinned: Bool = false,
        sortOrder: Int = 0
    ) {
        self.id = id
        self.tag = tag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: id) : tag
        self.name = name
        self.subscriptionId = subscriptionId
        self.kind = kind
        self.node = node
        self.customKdl = customKdl
        self.detourTarget = detourTarget
        self.detourBroken = detourBroken
        self.pinned = pinned
        self.sortOrder = sortOrder
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = (try c.decodeIfPresent(String.self, forKey: .id) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.id = decodedId
        let rawTag = (try c.decodeIfPresent(String.self, forKey: .tag) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.tag = rawTag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: decodedId) : rawTag
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        let rawKind = try c.decodeIfPresent(String.self, forKey: .kind) ?? WorkspaceOutboundKind.protocol.rawValue
        self.kind = WorkspaceOutboundKind.fromWire(rawKind)
        self.node = try c.decodeIfPresent(WorkspaceNodeConfig.self, forKey: .node) ?? WorkspaceNodeConfig()
        self.customKdl = try c.decodeIfPresent(String.self, forKey: .customKdl) ?? ""
        self.detourTarget = try c.decodeIfPresent(String.self, forKey: .detourTarget) ?? ""
        self.detourBroken = try c.decodeIfPresent(Bool.self, forKey: .detourBroken) ?? false
        self.pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        self.sortOrder = try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0
    }
}

/// Canonical Layer 1 portable `workspace.json` (`schema_version = 2`).
/// Zero host, path override, telemetry, or WebDAV credential fields.
public struct WorkspaceDocument: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 2
    public static let canonicalProxyGroupId = "grp_proxy"
    public static let canonicalProxyGroupTag = "proxy"
    public static let syncBlobNameV2 = "nexus-workspace-v2.enc"

    public var schemaVersion: Int
    public var revision: Int64
    public var updatedAtMs: Int64
    public var activeConfigMode: String
    public var activeRoutingSchemeId: String
    public var outbounds: [WorkspaceOutbound]
    public var groups: [WorkspaceGroup]
    public var subscriptions: [WorkspaceSubscriptionItem]
    public var routingSchemes: [WorkspaceRoutingScheme]
    public var dns: WorkspaceDnsConfig
    public var ruleSets: [WorkspaceRuleSetAsset]
    public var rawConfigs: [WorkspaceRawConfig]

    enum CodingKeys: String, CodingKey {
        case revision, outbounds, groups, subscriptions, dns
        case schemaVersion = "schema_version"
        case updatedAtMs = "updated_at_ms"
        case activeConfigMode = "active_config_mode"
        case activeRoutingSchemeId = "active_routing_scheme_id"
        case routingSchemes = "routing_schemes"
        case ruleSets = "rule_sets"
        case rawConfigs = "raw_configs"
    }

    public init(
        schemaVersion: Int = WorkspaceDocument.currentSchemaVersion,
        revision: Int64 = 1,
        updatedAtMs: Int64 = 0,
        activeConfigMode: String = "workspace",
        activeRoutingSchemeId: String = "",
        outbounds: [WorkspaceOutbound] = [],
        groups: [WorkspaceGroup] = [WorkspaceGroup.canonicalProxy()],
        subscriptions: [WorkspaceSubscriptionItem] = [],
        routingSchemes: [WorkspaceRoutingScheme] = WorkspaceDocument.defaultRoutingSchemes(),
        dns: WorkspaceDnsConfig = WorkspaceDnsConfig(),
        ruleSets: [WorkspaceRuleSetAsset] = [],
        rawConfigs: [WorkspaceRawConfig] = []
    ) {
        self.schemaVersion = schemaVersion
        self.revision = max(1, revision)
        self.updatedAtMs = max(0, updatedAtMs)
        self.activeConfigMode = activeConfigMode.isEmpty ? "workspace" : activeConfigMode
        let effectiveSchemes = routingSchemes.isEmpty ? Self.defaultRoutingSchemes() : routingSchemes
        self.routingSchemes = effectiveSchemes
        if !activeRoutingSchemeId.isEmpty && effectiveSchemes.contains(where: { $0.id == activeRoutingSchemeId }) {
            self.activeRoutingSchemeId = activeRoutingSchemeId
        } else {
            self.activeRoutingSchemeId = effectiveSchemes.first?.id ?? "rs_default"
        }
        self.outbounds = outbounds
        self.groups = groups.isEmpty ? [WorkspaceGroup.canonicalProxy()] : groups
        self.subscriptions = subscriptions
        self.dns = dns
        self.ruleSets = ruleSets
        self.rawConfigs = rawConfigs
    }

    public init(from decoder: Decoder) throws {
        let probe = try decoder.container(keyedBy: CodingKeys.self)
        guard probe.contains(.schemaVersion) else {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
        if try probe.decodeNil(forKey: .schemaVersion) {
            throw WorkspaceSchemaError.invalidSchemaVersionType
        }
        let ver: Int
        do {
            ver = try probe.decode(Int.self, forKey: .schemaVersion)
        } catch {
            throw WorkspaceSchemaError.invalidSchemaVersionType
        }
        guard ver == Self.currentSchemaVersion else {
            throw WorkspaceSchemaError.unsupportedSchemaVersion(ver)
        }
        self.schemaVersion = Self.currentSchemaVersion
        self.revision = max(1, try probe.decodeIfPresent(Int64.self, forKey: .revision) ?? 1)
        self.updatedAtMs = max(0, try probe.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0)
        let mode = try probe.decodeIfPresent(String.self, forKey: .activeConfigMode) ?? "workspace"
        self.activeConfigMode = mode.isEmpty ? "workspace" : mode
        self.outbounds = try probe.decodeIfPresent([WorkspaceOutbound].self, forKey: .outbounds) ?? []
        let decodedGroups = try probe.decodeIfPresent([WorkspaceGroup].self, forKey: .groups) ?? []
        self.groups = decodedGroups.isEmpty ? [WorkspaceGroup.canonicalProxy()] : decodedGroups
        self.subscriptions = try probe.decodeIfPresent([WorkspaceSubscriptionItem].self, forKey: .subscriptions) ?? []
        let decodedSchemes = try probe.decodeIfPresent([WorkspaceRoutingScheme].self, forKey: .routingSchemes) ?? []
        let effectiveSchemes = decodedSchemes.isEmpty ? Self.defaultRoutingSchemes() : decodedSchemes
        self.routingSchemes = effectiveSchemes
        let rawActiveScheme = try probe.decodeIfPresent(String.self, forKey: .activeRoutingSchemeId) ?? ""
        if !rawActiveScheme.isEmpty && effectiveSchemes.contains(where: { $0.id == rawActiveScheme }) {
            self.activeRoutingSchemeId = rawActiveScheme
        } else {
            self.activeRoutingSchemeId = effectiveSchemes.first?.id ?? "rs_default"
        }
        self.dns = try probe.decodeIfPresent(WorkspaceDnsConfig.self, forKey: .dns) ?? WorkspaceDnsConfig()
        self.ruleSets = try probe.decodeIfPresent([WorkspaceRuleSetAsset].self, forKey: .ruleSets) ?? []
        self.rawConfigs = try probe.decodeIfPresent([WorkspaceRawConfig].self, forKey: .rawConfigs) ?? []
    }

    public var canonicalProxyGroup: WorkspaceGroup? {
        groups.first(where: { $0.id == Self.canonicalProxyGroupId }) ?? groups.first
    }

    public var activeRawConfig: WorkspaceRawConfig? {
        guard activeConfigMode.hasPrefix("raw_config:") else { return nil }
        let targetId = String(activeConfigMode.dropFirst("raw_config:".count))
        return rawConfigs.first(where: { $0.id == targetId })
    }

    public func activeRoutingScheme() -> WorkspaceRoutingScheme {
        routingSchemes.first(where: { $0.id == activeRoutingSchemeId })
            ?? routingSchemes.first
            ?? Self.defaultRoutingSchemes()[0]
    }

    public func targetDisplayName(for targetRef: String) -> String {
        let norm = WorkspaceTagGenerator.normalizeTargetRef(targetRef)
        if norm == "direct" { return "直连" }
        if norm == "block" { return "拦截" }
        if let grp = groups.first(where: { $0.id == norm || $0.tag == norm }) { return grp.displayName }
        if let ob = outbounds.first(where: { $0.id == norm || $0.tag == norm }) { return ob.displayName }
        return norm.isEmpty ? "代理" : norm
    }

    /// Returns `true` if setting `outboundId.detourTarget = targetId` violates leaf-only DAG acyclicity.
    public func wouldCreateDetourCycle(outboundId: String, targetId: String) -> Bool {
        if targetId.isEmpty { return false }
        if targetId == outboundId { return true }
        guard outbounds.contains(where: { $0.id == targetId }) else { return true }
        let byId = Dictionary(uniqueKeysWithValues: outbounds.map { ($0.id, $0) })
        var visited: Set<String> = [outboundId]
        var current = targetId
        while !current.isEmpty {
            if visited.contains(current) { return true }
            visited.insert(current)
            guard let next = byId[current]?.detourTarget, !next.isEmpty else { break }
            current = next
        }
        return false
    }

    public static func defaultRoutingSchemes() -> [WorkspaceRoutingScheme] {
        [
            WorkspaceRoutingScheme(
                id: "rs_default",
                name: "默认分流",
                domainStrategy: "as-is",
                defaultTarget: canonicalProxyGroupId,
                rules: [
                    WorkspaceRoutingRule(
                        id: "private-lan",
                        enabled: true,
                        locked: true,
                        scope: "both",
                        target: "direct",
                        ips: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"]
                    ),
                ]
            ),
        ]
    }

    public func encodeCanonicalJSON(pretty: Bool = true) throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes] : [.sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(self)
        guard let text = String(data: data, encoding: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        return pretty ? text + "\n" : text
    }

    public static func decodeCanonicalJSON(_ rawJSON: String) throws -> WorkspaceDocument {
        guard let data = rawJSON.data(using: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        try StrictSchemaVersionScanner.validate(data: data, expected: Self.currentSchemaVersion)
        return try JSONDecoder().decode(WorkspaceDocument.self, from: data)
    }
}

private enum StrictSchemaVersionScanner {
    /// Verifies that `data` is a JSON object whose top-level `"schema_version"` field is present
    /// and represented as an exact JSON integer literal equal to `expected` (rejecting absent,
    /// `null`, strings like `"2"`, booleans, or floats/exponents like `2.0` / `2e0`).
    static func validate(data: Data, expected: Int) throws {
        let bytes = Array(data)
        var i = 0

        func skipWS() {
            while i < bytes.count {
                let b = bytes[i]
                if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                    i += 1
                } else {
                    break
                }
            }
        }

        func readString() throws -> String {
            guard i < bytes.count, bytes[i] == 0x22 else {
                throw WorkspaceSchemaError.invalidJSON
            }
            i += 1
            var out = ""
            while i < bytes.count {
                let b = bytes[i]
                if b == 0x22 {
                    i += 1
                    return out
                }
                if b == 0x5C {
                    i += 1
                    guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                    let esc = bytes[i]
                    i += 1
                    switch esc {
                    case 0x22: out.append("\"")
                    case 0x5C: out.append("\\")
                    case 0x2F: out.append("/")
                    case 0x62: out.append("\u{0008}")
                    case 0x66: out.append("\u{000C}")
                    case 0x6E: out.append("\n")
                    case 0x72: out.append("\r")
                    case 0x74: out.append("\t")
                    case 0x75:
                        guard i + 4 <= bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                        let hex = String(decoding: bytes[i..<(i + 4)], as: UTF8.self)
                        i += 4
                        guard let scalarVal = UInt32(hex, radix: 16) else {
                            throw WorkspaceSchemaError.invalidJSON
                        }
                        if let scalar = UnicodeScalar(scalarVal) {
                            out.unicodeScalars.append(scalar)
                        }
                    default:
                        throw WorkspaceSchemaError.invalidJSON
                    }
                } else if b < 0x20 {
                    throw WorkspaceSchemaError.invalidJSON
                } else {
                    let start = i
                    i += 1
                    while i < bytes.count && (bytes[i] & 0xC0) == 0x80 {
                        i += 1
                    }
                    out.append(String(decoding: bytes[start..<i], as: UTF8.self))
                }
            }
            throw WorkspaceSchemaError.invalidJSON
        }

        func skipValue() throws {
            skipWS()
            guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
            let b = bytes[i]
            if b == 0x22 {
                _ = try readString()
                return
            }
            if b == 0x7B || b == 0x5B {
                var depth = 0
                while i < bytes.count {
                    let c = bytes[i]
                    if c == 0x22 {
                        _ = try readString()
                        continue
                    }
                    if c == 0x7B || c == 0x5B {
                        depth += 1
                    } else if c == 0x7D || c == 0x5D {
                        depth -= 1
                        if depth == 0 {
                            i += 1
                            return
                        }
                    }
                    i += 1
                }
                throw WorkspaceSchemaError.invalidJSON
            }
            let start = i
            while i < bytes.count {
                let c = bytes[i]
                if c == 0x2C || c == 0x7D || c == 0x5D || c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D {
                    break
                }
                i += 1
            }
            if i == start { throw WorkspaceSchemaError.invalidJSON }
        }

        skipWS()
        if i + 3 <= bytes.count && bytes[i] == 0xEF && bytes[i + 1] == 0xBB && bytes[i + 2] == 0xBF {
            i += 3
            skipWS()
        }
        guard i < bytes.count, bytes[i] == 0x7B else {
            throw WorkspaceSchemaError.invalidJSON
        }
        i += 1
        skipWS()
        if i < bytes.count && bytes[i] == 0x7D {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
        var foundVersion = false
        while i < bytes.count {
            skipWS()
            let key = try readString()
            skipWS()
            guard i < bytes.count, bytes[i] == 0x3A else {
                throw WorkspaceSchemaError.invalidJSON
            }
            i += 1
            skipWS()
            if key == "schema_version" {
                foundVersion = true
                guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                let first = bytes[i]
                if first == 0x22 || first == 0x7B || first == 0x5B {
                    throw WorkspaceSchemaError.invalidSchemaVersionType
                }
                let tokenStart = i
                while i < bytes.count {
                    let c = bytes[i]
                    if c == 0x2C || c == 0x7D || c == 0x5D || c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D {
                        break
                    }
                    i += 1
                }
                let tokenBytes = Array(bytes[tokenStart..<i])
                let numBytes: ArraySlice<UInt8> = tokenBytes.first == 0x2D ? tokenBytes.dropFirst() : tokenBytes[...]
                guard !numBytes.isEmpty,
                      numBytes.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                      let parsed = Int(String(decoding: tokenBytes, as: UTF8.self))
                else {
                    throw WorkspaceSchemaError.invalidSchemaVersionType
                }
                guard parsed == expected else {
                    throw WorkspaceSchemaError.unsupportedSchemaVersion(parsed)
                }
            } else {
                try skipValue()
            }
            skipWS()
            guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
            if bytes[i] == 0x2C {
                i += 1
                continue
            }
            if bytes[i] == 0x7D {
                i += 1
                break
            }
            throw WorkspaceSchemaError.invalidJSON
        }
        guard foundVersion else {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
    }
}
