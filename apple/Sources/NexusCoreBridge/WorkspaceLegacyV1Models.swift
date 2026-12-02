import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Deterministic collision-free tag & v2 ID generator matching `src/provider/workspace_detail.cppm`.
public enum WorkspaceTagGenerator {
    /// Collision-free immutable Core tag: `"<prefix>" + slug(id, 44) + "_" + sha256(id)[:8]`.
    public static func makeCollisionFreeTag(prefix: String, id: String) -> String {
        var slug = ""
        for byte in id.utf8 {
            if slug.count >= 44 { break }
            let isAlnum = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
            if isAlnum || byte == 0x2D || byte == 0x5F {
                slug.append(Character(UnicodeScalar(byte)))
            } else if (byte == 0x20 || byte == 0x2E || byte == 0x2B || byte == 0x2F),
                      !slug.isEmpty,
                      slug.last != "-" {
                slug.append("-")
            }
        }
        while slug.first == "-" { slug.removeFirst() }
        while slug.last == "-" { slug.removeLast() }
        if slug.isEmpty { slug = "item" }
        let digestPrefix = String(sha256Hex(Data(id.utf8)).prefix(8))
        return "\(prefix)\(slug)_\(digestPrefix)"
    }

    public static func isCleanTag(_ tag: String) -> Bool {
        guard !tag.isEmpty, tag.utf8.count <= 64 else { return false }
        return tag.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || b == 0x2D || b == 0x5F
        }
    }

    public static func makeFreshV2ID(prefix: String, existing: Set<String> = []) -> String {
        for _ in 0..<64 {
            let hex = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12)
            let candidate = "\(prefix)\(hex)"
            if !existing.contains(candidate) { return candidate }
        }
        return "\(prefix)\(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12))"
    }

    public static func normalizeTargetRef(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        switch trimmed.lowercased() {
        case "direct": return "direct"
        case "block", "reject": return "block"
        case "proxy": return WorkspaceDocument.canonicalProxyGroupId
        default: return trimmed
        }
    }

    public static func sha256Hex(_ data: Data) -> String {
        #if canImport(CryptoKit)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #else
        return pureSwiftSha256Hex(data)
        #endif
    }

    #if !canImport(CryptoKit)
    private static func pureSwiftSha256Hex(_ data: Data) -> String {
        let k: [UInt32] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ]
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var bytes = [UInt8](data)
        let bitLen = UInt64(bytes.count) * 8
        bytes.append(0x80)
        while bytes.count % 64 != 56 { bytes.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8((bitLen >> UInt64(shift)) & 0xFF))
        }
        func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
        for chunkStart in stride(from: 0, to: bytes.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                let off = chunkStart + i * 4
                w[i] = (UInt32(bytes[off]) << 24) | (UInt32(bytes[off + 1]) << 16)
                    | (UInt32(bytes[off + 2]) << 8) | UInt32(bytes[off + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7]
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ ((~e) & g)
                let temp1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ temp1; d = c; c = b; b = a; a = temp1 &+ temp2
            }
            h[0] &+= a; h[1] &+= b; h[2] &+= c; h[3] &+= d
            h[4] &+= e; h[5] &+= f; h[6] &+= g; h[7] &+= hh
        }
        return h.map { String(format: "%08x", $0) }.joined()
    }
    #endif
}

// MARK: - Legacy Workspace v1 Decoders (for transparent v1 JSON & SQLite 1->2 upgrade)

internal struct LegacyV1PolicyGroup: Decodable, Sendable {
    var strategy: String = "selector"
    var memberIds: [String] = []
    var dynamicSubId: String = ""
    var includeRegex: String = ""
    var excludeRegex: String = ""
    var probeUrl: String = "https://www.gstatic.com/generate_204"
    var probeIntervalMs: Int64 = 300_000
    var toleranceMs: Int = 50
    var interruptExistConnections: Bool = false

    enum CodingKeys: String, CodingKey {
        case strategy
        case memberIds = "member_ids"
        case dynamicSubId = "dynamic_sub_id"
        case includeRegex = "include_regex"
        case excludeRegex = "exclude_regex"
        case probeUrl = "probe_url"
        case probeIntervalMs = "probe_interval_ms"
        case toleranceMs = "tolerance_ms"
        case interruptExistConnections = "interrupt_exist_connections"
    }

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        strategy = try c.decodeIfPresent(String.self, forKey: .strategy) ?? "selector"
        memberIds = try c.decodeIfPresent([String].self, forKey: .memberIds) ?? []
        dynamicSubId = try c.decodeIfPresent(String.self, forKey: .dynamicSubId) ?? ""
        includeRegex = try c.decodeIfPresent(String.self, forKey: .includeRegex) ?? ""
        excludeRegex = try c.decodeIfPresent(String.self, forKey: .excludeRegex) ?? ""
        probeUrl = try c.decodeIfPresent(String.self, forKey: .probeUrl) ?? "https://www.gstatic.com/generate_204"
        probeIntervalMs = try c.decodeIfPresent(Int64.self, forKey: .probeIntervalMs) ?? 300_000
        toleranceMs = try c.decodeIfPresent(Int.self, forKey: .toleranceMs) ?? 50
        interruptExistConnections = try c.decodeIfPresent(Bool.self, forKey: .interruptExistConnections) ?? false
    }
}

internal struct LegacyV1ProxyChain: Decodable, Sendable {
    var hopIds: [String] = []
    enum CodingKeys: String, CodingKey { case hopIds = "hop_ids" }
    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        hopIds = try c.decodeIfPresent([String].self, forKey: .hopIds) ?? []
    }
}

internal struct LegacyV1Profile: Decodable, Sendable {
    var id: String = ""
    var remarks: String = ""
    var subscriptionId: String = ""
    var isFromSub: Bool = false
    var kind: String = "node"
    var node: WorkspaceNodeConfig?
    var customOutboundKdl: String = ""
    var policyGroup: LegacyV1PolicyGroup?
    var proxyChain: LegacyV1ProxyChain?
    var fullCustomKdl: String = ""

    enum CodingKeys: String, CodingKey {
        case id, remarks, kind, node
        case subscriptionId = "subscription_id"
        case isFromSub = "is_from_sub"
        case customOutboundKdl = "custom_outbound_kdl"
        case policyGroup = "policy_group"
        case proxyChain = "proxy_chain"
        case fullCustomKdl = "full_custom_kdl"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try c.decodeIfPresent(String.self, forKey: .id) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        remarks = try c.decodeIfPresent(String.self, forKey: .remarks) ?? ""
        subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        isFromSub = try c.decodeIfPresent(Bool.self, forKey: .isFromSub) ?? false
        kind = (try c.decodeIfPresent(String.self, forKey: .kind) ?? "node").lowercased()
        node = try c.decodeIfPresent(WorkspaceNodeConfig.self, forKey: .node)
        customOutboundKdl = try c.decodeIfPresent(String.self, forKey: .customOutboundKdl) ?? ""
        policyGroup = try c.decodeIfPresent(LegacyV1PolicyGroup.self, forKey: .policyGroup)
        proxyChain = try c.decodeIfPresent(LegacyV1ProxyChain.self, forKey: .proxyChain)
        fullCustomKdl = try c.decodeIfPresent(String.self, forKey: .fullCustomKdl) ?? ""
    }
}

internal struct LegacyV1Subscription: Decodable, Sendable {
    var id: String = ""
    var remarks: String = ""
    var url: String = ""
    var moreUrls: [String] = []
    var enabled: Bool = true
    var autoUpdateMinutes: Int = 0
    var userAgent: String = ""
    var requestHeaders: [String: String] = [:]
    var includeRegex: String = ""
    var excludeRegex: String = ""
    var prevProfileId: String = ""
    var nextProfileId: String = ""
    var updatedAtMs: Int64 = 0
    var usage: WorkspaceSubscriptionUsage = WorkspaceSubscriptionUsage()

    enum CodingKeys: String, CodingKey {
        case id, remarks, url, enabled, usage
        case moreUrls = "more_urls"
        case autoUpdateMinutes = "auto_update_minutes"
        case userAgent = "user_agent"
        case requestHeaders = "request_headers"
        case includeRegex = "include_regex"
        case excludeRegex = "exclude_regex"
        case prevProfileId = "prev_profile_id"
        case nextProfileId = "next_profile_id"
        case updatedAtMs = "updated_at_ms"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        remarks = try c.decodeIfPresent(String.self, forKey: .remarks) ?? ""
        url = SubscriptionInfoParser.sanitizeSafeURL(try c.decodeIfPresent(String.self, forKey: .url) ?? "")
        moreUrls = (try c.decodeIfPresent([String].self, forKey: .moreUrls) ?? []).map(SubscriptionInfoParser.sanitizeSafeURL).filter { !$0.isEmpty }
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        autoUpdateMinutes = try c.decodeIfPresent(Int.self, forKey: .autoUpdateMinutes) ?? 0
        userAgent = try c.decodeIfPresent(String.self, forKey: .userAgent) ?? ""
        requestHeaders = try c.decodeIfPresent([String: String].self, forKey: .requestHeaders) ?? [:]
        includeRegex = try c.decodeIfPresent(String.self, forKey: .includeRegex) ?? ""
        excludeRegex = try c.decodeIfPresent(String.self, forKey: .excludeRegex) ?? ""
        prevProfileId = try c.decodeIfPresent(String.self, forKey: .prevProfileId) ?? ""
        nextProfileId = try c.decodeIfPresent(String.self, forKey: .nextProfileId) ?? ""
        updatedAtMs = try c.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0
        usage = try c.decodeIfPresent(WorkspaceSubscriptionUsage.self, forKey: .usage) ?? WorkspaceSubscriptionUsage()
    }
}

internal struct LegacyV1RoutingRule: Decodable, Sendable {
    var id: String = ""
    var enabled: Bool = true
    var locked: Bool = false
    var scope: String = "both"
    var targetType: String = "proxy"
    var targetProfileId: String = ""
    var domains: [String] = []
    var ips: [String] = []
    var ruleSets: [String] = []
    var ports: [String] = []
    var networks: [String] = []
    var protocols: [String] = []
    var desktopProcess: [String] = []
    var androidPackages: [String] = []
    var tlsFragment: Bool = false

    enum CodingKeys: String, CodingKey {
        case id, enabled, locked, scope, domains, ips, ports, networks, protocols
        case targetType = "target_type"
        case targetProfileId = "target_profile_id"
        case ruleSets = "rule_sets"
        case desktopProcess = "desktop_process"
        case androidPackages = "android_packages"
        case tlsFragment = "tls_fragment"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        locked = try c.decodeIfPresent(Bool.self, forKey: .locked) ?? false
        scope = try c.decodeIfPresent(String.self, forKey: .scope) ?? "both"
        targetType = try c.decodeIfPresent(String.self, forKey: .targetType) ?? "proxy"
        targetProfileId = try c.decodeIfPresent(String.self, forKey: .targetProfileId) ?? ""
        domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        ips = try c.decodeIfPresent([String].self, forKey: .ips) ?? []
        ruleSets = try c.decodeIfPresent([String].self, forKey: .ruleSets) ?? []
        ports = try c.decodeIfPresent([String].self, forKey: .ports) ?? []
        networks = try c.decodeIfPresent([String].self, forKey: .networks) ?? []
        protocols = try c.decodeIfPresent([String].self, forKey: .protocols) ?? []
        desktopProcess = try c.decodeIfPresent([String].self, forKey: .desktopProcess) ?? []
        androidPackages = try c.decodeIfPresent([String].self, forKey: .androidPackages) ?? []
        tlsFragment = try c.decodeIfPresent(Bool.self, forKey: .tlsFragment) ?? false
    }
}

internal struct LegacyV1RoutingProfile: Decodable, Sendable {
    var id: String = ""
    var name: String = ""
    var isActive: Bool = false
    var domainStrategy: String = "as-is"
    var defaultOutbound: String = "proxy"
    var autoDetectInterface: Bool = false
    var findProcess: Bool = false
    var rules: [LegacyV1RoutingRule] = []

    enum CodingKeys: String, CodingKey {
        case id, name, rules
        case isActive = "is_active"
        case domainStrategy = "domain_strategy"
        case defaultOutbound = "default_outbound"
        case autoDetectInterface = "auto_detect_interface"
        case findProcess = "find_process"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? "rs_default"
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        isActive = try c.decodeIfPresent(Bool.self, forKey: .isActive) ?? false
        domainStrategy = try c.decodeIfPresent(String.self, forKey: .domainStrategy) ?? "as-is"
        defaultOutbound = try c.decodeIfPresent(String.self, forKey: .defaultOutbound) ?? "proxy"
        autoDetectInterface = try c.decodeIfPresent(Bool.self, forKey: .autoDetectInterface) ?? false
        findProcess = try c.decodeIfPresent(Bool.self, forKey: .findProcess) ?? false
        rules = try c.decodeIfPresent([LegacyV1RoutingRule].self, forKey: .rules) ?? []
    }
}

internal struct LegacyV1FullTemplate: Decodable, Sendable {
    var enabled: Bool = false
    var templateKdl: String = ""

    enum CodingKeys: String, CodingKey {
        case enabled
        case templateKdl = "template_kdl"
    }

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        templateKdl = try c.decodeIfPresent(String.self, forKey: .templateKdl) ?? ""
    }
}

internal struct LegacyV1WorkspaceDocument: Decodable, Sendable {
    var schemaVersion: Int = 1
    var revision: Int64 = 1
    var updatedAtMs: Int64 = 0
    var profiles: [LegacyV1Profile] = []
    var subscriptions: [LegacyV1Subscription] = []
    var routingProfiles: [LegacyV1RoutingProfile] = []
    var dns: WorkspaceDnsConfig = WorkspaceDnsConfig()
    var ruleSetAssets: [WorkspaceRuleSetAsset] = []
    var fullTemplate: LegacyV1FullTemplate = LegacyV1FullTemplate()

    enum CodingKeys: String, CodingKey {
        case revision, profiles, subscriptions, dns
        case schemaVersion = "schema_version"
        case updatedAtMs = "updated_at_ms"
        case routingProfiles = "routing_profiles"
        case ruleSetAssets = "rule_set_assets"
        case fullTemplate = "full_template"
    }

    init(
        revision: Int64 = 1,
        updatedAtMs: Int64 = 0,
        profiles: [LegacyV1Profile] = [],
        subscriptions: [LegacyV1Subscription] = [],
        routingProfiles: [LegacyV1RoutingProfile] = [],
        dns: WorkspaceDnsConfig = WorkspaceDnsConfig(),
        ruleSetAssets: [WorkspaceRuleSetAsset] = [],
        fullTemplate: LegacyV1FullTemplate = LegacyV1FullTemplate()
    ) {
        self.revision = revision
        self.updatedAtMs = updatedAtMs
        self.profiles = profiles
        self.subscriptions = subscriptions
        self.routingProfiles = routingProfiles
        self.dns = dns
        self.ruleSetAssets = ruleSetAssets
        self.fullTemplate = fullTemplate
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        revision = max(1, try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 1)
        updatedAtMs = max(0, try c.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0)
        profiles = try c.decodeIfPresent([LegacyV1Profile].self, forKey: .profiles) ?? []
        subscriptions = try c.decodeIfPresent([LegacyV1Subscription].self, forKey: .subscriptions) ?? []
        routingProfiles = try c.decodeIfPresent([LegacyV1RoutingProfile].self, forKey: .routingProfiles) ?? []
        dns = try c.decodeIfPresent(WorkspaceDnsConfig.self, forKey: .dns) ?? WorkspaceDnsConfig()
        ruleSetAssets = try c.decodeIfPresent([WorkspaceRuleSetAsset].self, forKey: .ruleSetAssets) ?? []
        fullTemplate = try c.decodeIfPresent(LegacyV1FullTemplate.self, forKey: .fullTemplate) ?? LegacyV1FullTemplate()
    }
}
