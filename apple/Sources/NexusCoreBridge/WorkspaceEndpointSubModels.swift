import Foundation

/// Multi-peer WireGuard entry aligned 1:1 with `src/provider/workspace_types.cppm::WorkspaceWireGuardPeer`.
public struct WorkspaceWireGuardPeer: Codable, Sendable, Equatable {
    public var server: String
    public var port: Int
    public var publicKey: String
    public var presharedKey: String
    public var allowedIps: [String]
    public var reserved: String
    public var keepaliveS: Int

    enum CodingKeys: String, CodingKey {
        case server, port, reserved
        case publicKey = "public_key"
        case presharedKey = "preshared_key"
        case allowedIps = "allowed_ips"
        case keepaliveS = "keepalive_s"
    }

    public init(
        server: String = "",
        port: Int = 0,
        publicKey: String = "",
        presharedKey: String = "",
        allowedIps: [String] = [],
        reserved: String = "",
        keepaliveS: Int = 0
    ) {
        self.server = server
        self.port = port
        self.publicKey = publicKey
        self.presharedKey = presharedKey
        self.allowedIps = allowedIps
        self.reserved = reserved
        self.keepaliveS = keepaliveS
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        self.port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
        self.publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey) ?? ""
        self.presharedKey = try c.decodeIfPresent(String.self, forKey: .presharedKey) ?? ""
        self.allowedIps = try c.decodeIfPresent([String].self, forKey: .allowedIps) ?? []
        self.reserved = try c.decodeIfPresent(String.self, forKey: .reserved) ?? ""
        self.keepaliveS = try c.decodeIfPresent(Int.self, forKey: .keepaliveS) ?? 0
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if !server.isEmpty { try c.encode(server, forKey: .server) }
        if port != 0 { try c.encode(port, forKey: .port) }
        if !publicKey.isEmpty { try c.encode(publicKey, forKey: .publicKey) }
        if !presharedKey.isEmpty { try c.encode(presharedKey, forKey: .presharedKey) }
        if !allowedIps.isEmpty { try c.encode(allowedIps, forKey: .allowedIps) }
        if !reserved.isEmpty { try c.encode(reserved, forKey: .reserved) }
        if keepaliveS != 0 { try c.encode(keepaliveS, forKey: .keepaliveS) }
    }
}

/// OpenVPN pull-filter rule aligned 1:1 with `src/provider/workspace_types.cppm::WorkspaceOvpnPullFilter`.
public struct WorkspaceOvpnPullFilter: Codable, Sendable, Equatable {
    public var action: String
    public var prefix: String

    enum CodingKeys: String, CodingKey {
        case action, prefix
    }

    public init(action: String = "", prefix: String = "") {
        self.action = action
        self.prefix = prefix
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        self.prefix = try c.decodeIfPresent(String.self, forKey: .prefix) ?? ""
    }
}

/// Named HTTP client aligned 1:1 with `src/provider/workspace_types.cppm::WorkspaceHttpClient`.
public struct WorkspaceHttpClient: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tag }
    public var tag: String
    public var detourTarget: String
    public var domainResolver: String
    public var caFile: String
    public var sourceSubscriptionId: String

    enum CodingKeys: String, CodingKey {
        case tag
        case detourTarget = "detour_target"
        case domainResolver = "domain_resolver"
        case caFile = "ca_file"
        case sourceSubscriptionId = "source_subscription_id"
    }

    public init(
        tag: String,
        detourTarget: String = "direct",
        domainResolver: String = "",
        caFile: String = "",
        sourceSubscriptionId: String = ""
    ) {
        self.tag = tag
        self.detourTarget = detourTarget.isEmpty ? "direct" : detourTarget
        self.domainResolver = domainResolver
        self.caFile = caFile
        self.sourceSubscriptionId = sourceSubscriptionId
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tag = try c.decodeIfPresent(String.self, forKey: .tag) ?? ""
        let rawDetour = try c.decodeIfPresent(String.self, forKey: .detourTarget) ?? "direct"
        self.detourTarget = rawDetour.isEmpty ? "direct" : rawDetour
        self.domainResolver = try c.decodeIfPresent(String.self, forKey: .domainResolver) ?? ""
        self.caFile = try c.decodeIfPresent(String.self, forKey: .caFile) ?? ""
        self.sourceSubscriptionId = try c.decodeIfPresent(String.self, forKey: .sourceSubscriptionId) ?? ""
    }
}
