import Foundation

/// Canonical Layer 1 TLS settings matching `src/provider/workspace_types.cppm::WorkspaceTls`.
public struct WorkspaceTlsConfig: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var sni: String
    public var fingerprint: String
    public var keyExchange: String
    public var caPem: String
    public var certSha256: [String]
    public var realityPublicKey: String
    public var realityShortId: String
    public var realityMldsa65Verify: String
    public var echMode: String
    public var echConfig: String
    public var echQueryServerName: String
    public var fragment: Bool
    public var recordFragment: Bool
    public var alpn: [String]
    public var clientCertPem: String
    public var clientKeyPem: String

    enum CodingKeys: String, CodingKey {
        case enabled, sni, fingerprint, fragment, alpn
        case keyExchange = "key_exchange"
        case caPem = "ca_pem"
        case certSha256 = "cert_sha256"
        case realityPublicKey = "reality_public_key"
        case realityShortId = "reality_short_id"
        case realityMldsa65Verify = "reality_mldsa65_verify"
        case echMode = "ech_mode"
        case echConfig = "ech_config"
        case echQueryServerName = "ech_query_server_name"
        case recordFragment = "record_fragment"
        case clientCertPem = "client_cert_pem"
        case clientKeyPem = "client_key_pem"
    }

    public init(
        enabled: Bool = true,
        sni: String = "",
        fingerprint: String = "",
        keyExchange: String = "",
        caPem: String = "",
        certSha256: [String] = [],
        realityPublicKey: String = "",
        realityShortId: String = "",
        realityMldsa65Verify: String = "",
        echMode: String = "",
        echConfig: String = "",
        echQueryServerName: String = "",
        fragment: Bool = false,
        recordFragment: Bool = false,
        alpn: [String] = [],
        clientCertPem: String = "",
        clientKeyPem: String = ""
    ) {
        self.enabled = enabled
        self.sni = sni
        self.fingerprint = fingerprint
        self.keyExchange = keyExchange
        self.caPem = caPem
        self.certSha256 = certSha256
        self.realityPublicKey = realityPublicKey
        self.realityShortId = realityShortId
        self.realityMldsa65Verify = realityMldsa65Verify
        self.echMode = echMode
        self.echConfig = echConfig
        self.echQueryServerName = echQueryServerName
        self.fragment = fragment
        self.recordFragment = recordFragment
        self.alpn = alpn
        self.clientCertPem = clientCertPem
        self.clientKeyPem = clientKeyPem
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.sni = try c.decodeIfPresent(String.self, forKey: .sni) ?? ""
        self.fingerprint = try c.decodeIfPresent(String.self, forKey: .fingerprint) ?? ""
        self.keyExchange = try c.decodeIfPresent(String.self, forKey: .keyExchange) ?? ""
        self.caPem = try c.decodeIfPresent(String.self, forKey: .caPem) ?? ""
        self.certSha256 = try c.decodeIfPresent([String].self, forKey: .certSha256) ?? []
        self.realityPublicKey = try c.decodeIfPresent(String.self, forKey: .realityPublicKey) ?? ""
        self.realityShortId = try c.decodeIfPresent(String.self, forKey: .realityShortId) ?? ""
        self.realityMldsa65Verify = try c.decodeIfPresent(String.self, forKey: .realityMldsa65Verify) ?? ""
        self.echMode = try c.decodeIfPresent(String.self, forKey: .echMode) ?? ""
        self.echConfig = try c.decodeIfPresent(String.self, forKey: .echConfig) ?? ""
        self.echQueryServerName = try c.decodeIfPresent(String.self, forKey: .echQueryServerName) ?? ""
        self.fragment = try c.decodeIfPresent(Bool.self, forKey: .fragment) ?? false
        self.recordFragment = try c.decodeIfPresent(Bool.self, forKey: .recordFragment) ?? false
        self.alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? []
        self.clientCertPem = try c.decodeIfPresent(String.self, forKey: .clientCertPem) ?? ""
        self.clientKeyPem = try c.decodeIfPresent(String.self, forKey: .clientKeyPem) ?? ""
    }
}

/// Canonical Layer 1 transport settings; normalizes `"tcp"`, `"raw"`, and `"none"` to `""`.
public struct WorkspaceTransportConfig: Codable, Sendable, Equatable {
    public var type: String
    public var host: String
    public var path: String
    public var serviceName: String
    public var authority: String
    public var xhttpMode: String
    public var xhttpProtocol: String
    public var headers: [String: String]
    public var maxEarlyData: Int
    public var earlyDataHeaderName: String
    public var grpcIdleTimeoutMs: Int
    public var grpcPingTimeoutMs: Int
    public var grpcPermitWithoutStream: Bool

    enum CodingKeys: String, CodingKey {
        case type, host, path, authority, headers
        case serviceName = "service_name"
        case xhttpMode = "xhttp_mode"
        case xhttpProtocol = "xhttp_protocol"
        case maxEarlyData = "max_early_data"
        case earlyDataHeaderName = "early_data_header_name"
        case grpcIdleTimeoutMs = "grpc_idle_timeout_ms"
        case grpcPingTimeoutMs = "grpc_ping_timeout_ms"
        case grpcPermitWithoutStream = "grpc_permit_without_stream"
    }

    public static func normalizeType(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return (lower == "tcp" || lower == "raw" || lower == "none") ? "" : lower
    }

    public init(
        type: String = "",
        host: String = "",
        path: String = "",
        serviceName: String = "",
        authority: String = "",
        xhttpMode: String = "",
        xhttpProtocol: String = "",
        headers: [String: String] = [:],
        maxEarlyData: Int = 0,
        earlyDataHeaderName: String = "",
        grpcIdleTimeoutMs: Int = 0,
        grpcPingTimeoutMs: Int = 0,
        grpcPermitWithoutStream: Bool = false
    ) {
        self.type = Self.normalizeType(type)
        self.host = host
        self.path = path
        self.serviceName = serviceName
        self.authority = authority
        self.xhttpMode = xhttpMode
        self.xhttpProtocol = xhttpProtocol
        self.headers = headers
        self.maxEarlyData = max(0, min(8192, maxEarlyData))
        self.earlyDataHeaderName = earlyDataHeaderName
        self.grpcIdleTimeoutMs = max(0, grpcIdleTimeoutMs)
        self.grpcPingTimeoutMs = max(0, grpcPingTimeoutMs)
        self.grpcPermitWithoutStream = grpcPermitWithoutStream
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.type = Self.normalizeType(try c.decodeIfPresent(String.self, forKey: .type) ?? "")
        self.host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        self.path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        self.serviceName = try c.decodeIfPresent(String.self, forKey: .serviceName) ?? ""
        self.authority = try c.decodeIfPresent(String.self, forKey: .authority) ?? ""
        self.xhttpMode = try c.decodeIfPresent(String.self, forKey: .xhttpMode) ?? ""
        self.xhttpProtocol = try c.decodeIfPresent(String.self, forKey: .xhttpProtocol) ?? ""
        self.headers = try c.decodeIfPresent([String: String].self, forKey: .headers) ?? [:]
        self.maxEarlyData = max(0, min(8192, try c.decodeIfPresent(Int.self, forKey: .maxEarlyData) ?? 0))
        self.earlyDataHeaderName = try c.decodeIfPresent(String.self, forKey: .earlyDataHeaderName) ?? ""
        self.grpcIdleTimeoutMs = max(0, try c.decodeIfPresent(Int.self, forKey: .grpcIdleTimeoutMs) ?? 0)
        self.grpcPingTimeoutMs = max(0, try c.decodeIfPresent(Int.self, forKey: .grpcPingTimeoutMs) ?? 0)
        self.grpcPermitWithoutStream = try c.decodeIfPresent(Bool.self, forKey: .grpcPermitWithoutStream) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(Self.normalizeType(type), forKey: .type)
        try c.encode(host, forKey: .host)
        try c.encode(path, forKey: .path)
        try c.encode(serviceName, forKey: .serviceName)
        try c.encode(authority, forKey: .authority)
        try c.encode(xhttpMode, forKey: .xhttpMode)
        try c.encode(xhttpProtocol, forKey: .xhttpProtocol)
        try c.encode(headers, forKey: .headers)
        if maxEarlyData > 0 { try c.encode(maxEarlyData, forKey: .maxEarlyData) }
        if !earlyDataHeaderName.isEmpty { try c.encode(earlyDataHeaderName, forKey: .earlyDataHeaderName) }
        if grpcIdleTimeoutMs > 0 { try c.encode(grpcIdleTimeoutMs, forKey: .grpcIdleTimeoutMs) }
        if grpcPingTimeoutMs > 0 { try c.encode(grpcPingTimeoutMs, forKey: .grpcPingTimeoutMs) }
        if grpcPermitWithoutStream { try c.encode(grpcPermitWithoutStream, forKey: .grpcPermitWithoutStream) }
    }
}

public struct WorkspaceMultiplexConfig: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var protocolName: String
    public var maxConnections: Int
    public var padding: Bool

    enum CodingKeys: String, CodingKey {
        case enabled
        case protocolName = "protocol"
        case maxConnections = "max_connections"
        case padding
    }

    public init(
        enabled: Bool = false,
        protocolName: String = "smux-v2",
        maxConnections: Int = 0,
        padding: Bool = false
    ) {
        self.enabled = enabled
        self.protocolName = protocolName
        self.maxConnections = maxConnections
        self.padding = padding
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        self.protocolName = try c.decodeIfPresent(String.self, forKey: .protocolName) ?? "smux-v2"
        self.maxConnections = try c.decodeIfPresent(Int.self, forKey: .maxConnections) ?? 0
        self.padding = try c.decodeIfPresent(Bool.self, forKey: .padding) ?? false
    }
}

public struct WorkspaceNodeConfig: Codable, Sendable, Equatable {
    public var protocolName: String
    public var server: String
    public var port: Int
    public var username: String
    public var password: String
    public var method: String
    public var flow: String
    public var encryption: String
    public var packetEncoding: String
    public var tls: WorkspaceTlsConfig
    public var transport: WorkspaceTransportConfig
    public var multiplex: WorkspaceMultiplexConfig
    public var extra: WorkspaceNodeExtraConfig

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case server, port, username, password, method, flow, encryption, tls, transport, multiplex, extra
        case packetEncoding = "packet_encoding"
    }

    public init(
        protocolName: String = "vless",
        server: String = "",
        port: Int = 443,
        username: String = "",
        password: String = "",
        method: String = "",
        flow: String = "",
        encryption: String = "",
        packetEncoding: String = "",
        tls: WorkspaceTlsConfig = WorkspaceTlsConfig(),
        transport: WorkspaceTransportConfig = WorkspaceTransportConfig(),
        multiplex: WorkspaceMultiplexConfig = WorkspaceMultiplexConfig(),
        extra: WorkspaceNodeExtraConfig = WorkspaceNodeExtraConfig()
    ) {
        self.protocolName = protocolName
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.method = method
        self.flow = flow
        self.encryption = encryption
        self.packetEncoding = packetEncoding
        self.tls = tls
        self.transport = transport
        self.multiplex = multiplex
        self.extra = extra
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.protocolName = try c.decodeIfPresent(String.self, forKey: .protocolName) ?? "vless"
        self.server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        self.port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 443
        self.username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        self.password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        self.method = try c.decodeIfPresent(String.self, forKey: .method) ?? ""
        self.flow = try c.decodeIfPresent(String.self, forKey: .flow) ?? ""
        self.encryption = try c.decodeIfPresent(String.self, forKey: .encryption) ?? ""
        self.packetEncoding = try c.decodeIfPresent(String.self, forKey: .packetEncoding) ?? ""
        self.tls = try c.decodeIfPresent(WorkspaceTlsConfig.self, forKey: .tls) ?? WorkspaceTlsConfig()
        self.transport = try c.decodeIfPresent(WorkspaceTransportConfig.self, forKey: .transport) ?? WorkspaceTransportConfig()
        self.multiplex = try c.decodeIfPresent(WorkspaceMultiplexConfig.self, forKey: .multiplex) ?? WorkspaceMultiplexConfig()
        self.extra = try c.decodeIfPresent(WorkspaceNodeExtraConfig.self, forKey: .extra) ?? WorkspaceNodeExtraConfig()
    }
}
