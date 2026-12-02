import Foundation

/// Validation and loopback/LAN-auth helpers for Layer 3 Apple host `inbounds[]`.
public enum AppleHostInboundValidation {
    /// Parses `host:port` or `[ipv6]:port` requiring an explicit numeric port in `1...65535`.
    public static func parseListenEndpoint(_ listen: String) -> (host: String, port: Int)? {
        let trimmed = listen.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            guard !host.isEmpty, rest.first == ":" else { return nil }
            let portStr = String(rest.dropFirst())
            guard let port = parseValidPort(portStr) else { return nil }
            return (host, port)
        }
        guard let colon = trimmed.firstIndex(of: ":"), colon == trimmed.lastIndex(of: ":") else {
            return nil
        }
        let host = String(trimmed[..<colon])
        let portStr = String(trimmed[trimmed.index(after: colon)...])
        guard !host.isEmpty, let port = parseValidPort(portStr) else { return nil }
        return (host, port)
    }

    /// Returns `true` when `listen` targets a loopback host (`127.0.0.0/8`, `::1`, `localhost`).
    public static func isLoopbackListen(_ listen: String) -> Bool {
        let host: String
        if let parsed = parseListenEndpoint(listen) {
            host = parsed.host.lowercased()
        } else {
            let trimmed = listen.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if trimmed.hasPrefix("["), let close = trimmed.firstIndex(of: "]") {
                host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            } else if let colon = trimmed.firstIndex(of: ":"), colon == trimmed.lastIndex(of: ":") {
                host = String(trimmed[..<colon])
            } else {
                host = trimmed
            }
        }
        if host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1" {
            return true
        }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4, octets[0] == "127" else { return false }
        return octets.allSatisfy { part in
            !part.isEmpty && part.allSatisfy({ $0.isASCII && $0.isNumber }) && UInt8(part) != nil
        }
    }

    /// Emits LAN auth credentials only on LAN-exposed listeners (never on loopback-only listeners).
    public static func shouldAttachLanAuth(
        tag: String,
        listen: String,
        allowLan: Bool,
        username: String,
        password: String
    ) -> Bool {
        guard !username.isEmpty && !password.isEmpty else { return false }
        return allowLan || !isLoopbackListen(listen) || tag == "lan-in"
    }

    private static func parseValidPort(_ raw: String) -> Int? {
        guard !raw.isEmpty,
              raw.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = Int(raw),
              (1...65535).contains(value)
        else { return nil }
        return value
    }
}

/// Canonical multi-inbound host definition matching `src/provider/workspace_types.cppm::HostInboundConfig`.
public struct AppleHostInboundConfig: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tag }
    public var tag: String
    public var type: String
    public var enabled: Bool
    public var listen: String
    public var allowLan: Bool
    public var username: String
    public var password: String
    public var interfaceName: String
    public var deviceMode: String
    public var mtu: Int
    public var inet4Address: String
    public var inet6Address: String
    public var autoRoute: Bool
    public var strictRoute: Bool
    public var routeExcludePrivate: Bool
    public var routeExclude: [String]
    public var endpointIndependentNat: Bool?

    enum CodingKeys: String, CodingKey {
        case tag, type, enabled, listen, username, password, mtu
        case allowLan = "allow_lan"
        case interfaceName = "interface_name"
        case deviceMode = "device_mode"
        case inet4Address = "inet4_address"
        case inet6Address = "inet6_address"
        case autoRoute = "auto_route"
        case strictRoute = "strict_route"
        case routeExcludePrivate = "route_exclude_private"
        case routeExclude = "route_exclude"
        case endpointIndependentNat = "endpoint_independent_nat"
    }

    public init(
        tag: String,
        type: String,
        enabled: Bool = true,
        listen: String = "",
        allowLan: Bool = false,
        username: String = "",
        password: String = "",
        interfaceName: String = "",
        deviceMode: String = "",
        mtu: Int = 1500,
        inet4Address: String = "",
        inet6Address: String = "",
        autoRoute: Bool = false,
        strictRoute: Bool = false,
        routeExcludePrivate: Bool = true,
        routeExclude: [String] = [],
        endpointIndependentNat: Bool? = nil
    ) {
        self.tag = tag
        self.type = type
        self.enabled = enabled
        self.listen = listen
        self.allowLan = allowLan
        self.username = username
        self.password = password
        self.interfaceName = interfaceName
        self.deviceMode = deviceMode
        self.mtu = mtu
        self.inet4Address = inet4Address
        self.inet6Address = inet6Address
        self.autoRoute = autoRoute
        self.strictRoute = strictRoute
        self.routeExcludePrivate = routeExcludePrivate
        self.routeExclude = routeExclude
        self.endpointIndependentNat = endpointIndependentNat
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedType = (try c.decodeIfPresent(String.self, forKey: .type) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !decodedType.isEmpty else {
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: c,
                debugDescription: "host inbound missing required type"
            )
        }
        let decodedListen = (try c.decodeIfPresent(String.self, forKey: .listen) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !decodedListen.isEmpty && AppleHostInboundValidation.parseListenEndpoint(decodedListen) == nil {
            throw DecodingError.dataCorruptedError(
                forKey: .listen,
                in: c,
                debugDescription: "invalid host inbound listen endpoint: \(decodedListen)"
            )
        }
        let decodedMtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? 1500
        guard (0...65535).contains(decodedMtu) else {
            throw DecodingError.dataCorruptedError(
                forKey: .mtu,
                in: c,
                debugDescription: "host inbound mtu out of range (0...65535): \(decodedMtu)"
            )
        }

        self.tag = try c.decodeIfPresent(String.self, forKey: .tag) ?? ""
        self.type = decodedType
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.listen = decodedListen
        self.allowLan = try c.decodeIfPresent(Bool.self, forKey: .allowLan) ?? false
        self.username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        self.password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        self.interfaceName = try c.decodeIfPresent(String.self, forKey: .interfaceName) ?? ""
        self.deviceMode = try c.decodeIfPresent(String.self, forKey: .deviceMode) ?? ""
        self.mtu = decodedMtu
        self.inet4Address = try c.decodeIfPresent(String.self, forKey: .inet4Address) ?? ""
        self.inet6Address = try c.decodeIfPresent(String.self, forKey: .inet6Address) ?? ""
        self.autoRoute = try c.decodeIfPresent(Bool.self, forKey: .autoRoute) ?? false
        self.strictRoute = try c.decodeIfPresent(Bool.self, forKey: .strictRoute) ?? false
        self.routeExcludePrivate = try c.decodeIfPresent(Bool.self, forKey: .routeExcludePrivate) ?? true
        self.routeExclude = try c.decodeIfPresent([String].self, forKey: .routeExclude) ?? []
        self.endpointIndependentNat = try c.decodeIfPresent(Bool.self, forKey: .endpointIndependentNat)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(tag, forKey: .tag)
        try c.encode(type, forKey: .type)
        try c.encode(enabled, forKey: .enabled)
        if !listen.isEmpty { try c.encode(listen, forKey: .listen) }
        try c.encode(allowLan, forKey: .allowLan)
        if !username.isEmpty { try c.encode(username, forKey: .username) }
        if !password.isEmpty { try c.encode(password, forKey: .password) }
        if !interfaceName.isEmpty { try c.encode(interfaceName, forKey: .interfaceName) }
        if !deviceMode.isEmpty { try c.encode(deviceMode, forKey: .deviceMode) }
        try c.encode(mtu, forKey: .mtu)
        if !inet4Address.isEmpty { try c.encode(inet4Address, forKey: .inet4Address) }
        if !inet6Address.isEmpty { try c.encode(inet6Address, forKey: .inet6Address) }
        try c.encode(autoRoute, forKey: .autoRoute)
        try c.encode(strictRoute, forKey: .strictRoute)
        try c.encode(routeExcludePrivate, forKey: .routeExcludePrivate)
        if !routeExclude.isEmpty { try c.encode(routeExclude, forKey: .routeExclude) }
        if let endpointIndependentNat {
            try c.encode(endpointIndependentNat, forKey: .endpointIndependentNat)
        }
    }
}
