import Foundation

/// Canonical Layer 1 v2 routing rule (`src/provider/workspace_types.cppm::WorkspaceRoutingRule`).
/// Uses uniform `target` (`"direct" | "block" | <outbound_id> | <group_id>`).
public struct WorkspaceRoutingRule: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var enabled: Bool
    public var locked: Bool
    public var scope: String
    public var target: String
    public var targetMissing: Bool
    public var invert: Bool
    public var domains: [String]
    public var ips: [String]
    public var ruleSets: [String]
    public var ports: [String]
    public var sourceIps: [String]
    public var sourcePorts: [String]
    public var networks: [String]
    public var protocols: [String]
    public var desktopProcess: [String]
    public var androidPackages: [String]
    public var tlsFragment: Bool

    enum CodingKeys: String, CodingKey {
        case id, enabled, locked, scope, target, invert, domains, ips, ports, networks, protocols
        case targetMissing = "target_missing"
        case ruleSets = "rule_sets"
        case sourceIps = "source_ips"
        case sourcePorts = "source_ports"
        case desktopProcess = "desktop_process"
        case androidPackages = "android_packages"
        case tlsFragment = "tls_fragment"
    }

    public init(
        id: String,
        enabled: Bool = true,
        locked: Bool = false,
        scope: String = "both",
        target: String = WorkspaceDocument.canonicalProxyGroupId,
        targetMissing: Bool = false,
        invert: Bool = false,
        domains: [String] = [],
        ips: [String] = [],
        ruleSets: [String] = [],
        ports: [String] = [],
        sourceIps: [String] = [],
        sourcePorts: [String] = [],
        networks: [String] = [],
        protocols: [String] = [],
        desktopProcess: [String] = [],
        androidPackages: [String] = [],
        tlsFragment: Bool = false
    ) {
        self.id = id
        self.enabled = enabled
        self.locked = locked
        self.scope = scope
        self.target = WorkspaceTagGenerator.normalizeTargetRef(target)
        self.targetMissing = targetMissing
        self.invert = invert
        self.domains = domains
        self.ips = ips
        self.ruleSets = ruleSets
        self.ports = ports
        self.sourceIps = sourceIps
        self.sourcePorts = sourcePorts
        self.networks = networks
        self.protocols = protocols
        self.desktopProcess = desktopProcess
        self.androidPackages = androidPackages
        self.tlsFragment = tlsFragment
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.locked = try c.decodeIfPresent(Bool.self, forKey: .locked) ?? false
        self.scope = try c.decodeIfPresent(String.self, forKey: .scope) ?? "both"
        let rawTarget = try c.decodeIfPresent(String.self, forKey: .target) ?? WorkspaceDocument.canonicalProxyGroupId
        self.target = WorkspaceTagGenerator.normalizeTargetRef(rawTarget)
        self.targetMissing = try c.decodeIfPresent(Bool.self, forKey: .targetMissing) ?? false
        self.invert = try c.decodeIfPresent(Bool.self, forKey: .invert) ?? false
        self.domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.ips = try c.decodeIfPresent([String].self, forKey: .ips) ?? []
        self.ruleSets = try c.decodeIfPresent([String].self, forKey: .ruleSets) ?? []
        self.ports = try c.decodeIfPresent([String].self, forKey: .ports) ?? []
        self.sourceIps = try c.decodeIfPresent([String].self, forKey: .sourceIps) ?? []
        self.sourcePorts = try c.decodeIfPresent([String].self, forKey: .sourcePorts) ?? []
        self.networks = try c.decodeIfPresent([String].self, forKey: .networks) ?? []
        self.protocols = try c.decodeIfPresent([String].self, forKey: .protocols) ?? []
        self.desktopProcess = try c.decodeIfPresent([String].self, forKey: .desktopProcess) ?? []
        self.androidPackages = try c.decodeIfPresent([String].self, forKey: .androidPackages) ?? []
        self.tlsFragment = try c.decodeIfPresent(Bool.self, forKey: .tlsFragment) ?? false
    }
}

/// Canonical Layer 1 v2 named Routing Scheme (`routing_schemes[]`), orthogonal to `Rule | Global | Direct` mode.
public struct WorkspaceRoutingScheme: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var sourceSubscriptionId: String
    public var domainStrategy: String
    public var defaultTarget: String
    public var rules: [WorkspaceRoutingRule]

    enum CodingKeys: String, CodingKey {
        case id, name, rules
        case sourceSubscriptionId = "source_subscription_id"
        case domainStrategy = "domain_strategy"
        case defaultTarget = "default_target"
    }

    public init(
        id: String,
        name: String,
        sourceSubscriptionId: String = "",
        domainStrategy: String = "as-is",
        defaultTarget: String = WorkspaceDocument.canonicalProxyGroupId,
        rules: [WorkspaceRoutingRule] = []
    ) {
        self.id = id
        self.name = name
        self.sourceSubscriptionId = sourceSubscriptionId
        self.domainStrategy = domainStrategy
        self.defaultTarget = WorkspaceTagGenerator.normalizeTargetRef(defaultTarget)
        self.rules = rules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? "rs_default"
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "默认分流"
        self.sourceSubscriptionId = try c.decodeIfPresent(String.self, forKey: .sourceSubscriptionId) ?? ""
        self.domainStrategy = try c.decodeIfPresent(String.self, forKey: .domainStrategy) ?? "as-is"
        let rawDef = try c.decodeIfPresent(String.self, forKey: .defaultTarget) ?? WorkspaceDocument.canonicalProxyGroupId
        self.defaultTarget = WorkspaceTagGenerator.normalizeTargetRef(rawDef)
        self.rules = try c.decodeIfPresent([WorkspaceRoutingRule].self, forKey: .rules) ?? []
    }
}

public struct WorkspaceRuleSetAsset: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tag }
    public var tag: String
    public var sourceType: String
    public var format: String
    public var path: String
    public var url: String
    public var sha256: String
    public var httpClient: String
    public var sourceSubscriptionId: String
    public var updateIntervalMs: Int64

    enum CodingKeys: String, CodingKey {
        case tag, format, path, url, sha256
        case sourceType = "source_type"
        case httpClient = "http_client"
        case sourceSubscriptionId = "source_subscription_id"
        case updateIntervalMs = "update_interval_ms"
    }

    public init(
        tag: String,
        sourceType: String = "local",
        format: String = "nxmm",
        path: String = "",
        url: String = "",
        sha256: String = "",
        httpClient: String = "",
        sourceSubscriptionId: String = "",
        updateIntervalMs: Int64 = 3_600_000
    ) {
        self.tag = tag
        self.sourceType = sourceType
        self.format = format
        self.path = path
        self.url = url
        self.sha256 = sha256
        self.httpClient = httpClient
        self.sourceSubscriptionId = sourceSubscriptionId
        self.updateIntervalMs = updateIntervalMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tag = try c.decodeIfPresent(String.self, forKey: .tag) ?? ""
        self.sourceType = try c.decodeIfPresent(String.self, forKey: .sourceType) ?? "local"
        self.format = try c.decodeIfPresent(String.self, forKey: .format) ?? "nxmm"
        self.path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        self.url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        self.sha256 = try c.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        self.httpClient = try c.decodeIfPresent(String.self, forKey: .httpClient) ?? ""
        self.sourceSubscriptionId = try c.decodeIfPresent(String.self, forKey: .sourceSubscriptionId) ?? ""
        self.updateIntervalMs = try c.decodeIfPresent(Int64.self, forKey: .updateIntervalMs) ?? 3_600_000
    }
}

/// Full manual raw config isolated strictly under `Settings -> Advanced` (`raw_configs[]`).
public struct WorkspaceRawConfig: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var subscriptionId: String
    public var untrusted: Bool
    public var overrideDns: Bool
    public var kdl: String

    enum CodingKeys: String, CodingKey {
        case id, name, untrusted, kdl
        case subscriptionId = "subscription_id"
        case overrideDns = "override_dns"
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "原始配置" : trimmed
    }

    public init(
        id: String,
        name: String,
        subscriptionId: String = "",
        untrusted: Bool = false,
        overrideDns: Bool = false,
        kdl: String = ""
    ) {
        self.id = id
        self.name = name
        self.subscriptionId = subscriptionId
        self.untrusted = untrusted
        self.overrideDns = overrideDns
        self.kdl = kdl
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        self.untrusted = try c.decodeIfPresent(Bool.self, forKey: .untrusted) ?? false
        self.overrideDns = try c.decodeIfPresent(Bool.self, forKey: .overrideDns) ?? false
        self.kdl = try c.decodeIfPresent(String.self, forKey: .kdl) ?? ""
    }
}
