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
            guard !host.isEmpty, host.contains(":"), !host.contains("["), !host.contains("]"), rest.first == ":" else {
                return nil
            }
            let portStr = String(rest.dropFirst())
            guard let port = parseValidPort(portStr) else { return nil }
            return (host, port)
        }
        guard let colon = trimmed.firstIndex(of: ":"), colon == trimmed.lastIndex(of: ":") else {
            return nil
        }
        let host = String(trimmed[..<colon])
        let portStr = String(trimmed[trimmed.index(after: colon)...])
        guard !host.isEmpty, !host.contains("["), !host.contains("]"), let port = parseValidPort(portStr) else {
            return nil
        }
        return (host, port)
    }

    /// Returns `true` when `rawHost` parses as RFC 4291 IPv6 loopback (`::1`, `0::1`, `0:0::0001`, `::0.0.0.1`, etc.).
    public static func isIPv6Loopback(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            host = String(host.dropFirst().dropLast())
        }
        guard !host.isEmpty, host.contains(":") else { return false }
        func parseIPv4Tail(_ tok: Substring) -> (UInt16, UInt16)? {
            let parts = tok.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4 else { return nil }
            var oct: [UInt16] = []
            oct.reserveCapacity(4)
            for p in parts {
                guard !p.isEmpty, p.count <= 3,
                      !(p.count > 1 && p.first == "0"),
                      p.allSatisfy({ $0.isASCII && $0.isNumber }),
                      let v = UInt8(p)
                else { return nil }
                oct.append(UInt16(v))
            }
            return ((oct[0] << 8) | oct[1], (oct[2] << 8) | oct[3])
        }
        func parseSide(_ side: Substring, allowIPv4Tail: Bool) -> [UInt16]? {
            if side.isEmpty { return [] }
            let parts = side.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count <= 8 else { return nil }
            var out: [UInt16] = []
            out.reserveCapacity(parts.count + 1)
            for (idx, tok) in parts.enumerated() {
                if allowIPv4Tail, idx == parts.count - 1, tok.contains(".") {
                    guard let (hi, lo) = parseIPv4Tail(tok), out.count + 2 <= 8 else { return nil }
                    out.append(hi)
                    out.append(lo)
                } else {
                    guard out.count < 8, !tok.isEmpty, tok.count <= 4,
                          tok.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                          let val = UInt16(tok, radix: 16)
                    else { return nil }
                    out.append(val)
                }
            }
            return out
        }
        var full = [UInt16](repeating: 0, count: 8)
        if let dbl = host.range(of: "::") {
            let after = host[dbl.upperBound...]
            if after.range(of: "::") != nil { return false }
            guard let left = parseSide(host[..<dbl.lowerBound], allowIPv4Tail: false),
                  let right = parseSide(after, allowIPv4Tail: true),
                  left.count + right.count < 8
            else { return false }
            for i in left.indices { full[i] = left[i] }
            for i in right.indices { full[8 - right.count + i] = right[i] }
        } else {
            guard let groups = parseSide(host[...], allowIPv4Tail: true), groups.count == 8 else { return false }
            full = groups
        }
        for i in 0..<7 where full[i] != 0 { return false }
        return full[7] == 1
    }

    /// Returns `true` when `rawHost` is `localhost`, `127.0.0.0/8`, or any IPv6 loopback representation.
    public static func isLoopbackHost(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            host = String(host.dropFirst().dropLast())
        }
        guard !host.isEmpty else { return false }
        if host == "localhost" { return true }
        if host.contains(":") { return isIPv6Loopback(host) }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4, octets[0] == "127" else { return false }
        return octets.allSatisfy { part in
            !part.isEmpty && part.allSatisfy({ $0.isASCII && $0.isNumber }) && UInt8(part) != nil
        }
    }

    /// Returns `true` when `listen` is a valid `host:port` / `[ipv6]:port` endpoint targeting loopback (`127.0.0.0/8`, `::1`, `localhost`).
    public static func isLoopbackListen(_ listen: String) -> Bool {
        guard let parsed = parseListenEndpoint(listen) else { return false }
        let trimmed = listen.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("[") {
            return isIPv6Loopback(parsed.host)
        }
        return isLoopbackHost(parsed.host)
    }

    /// Emits LAN auth credentials only on LAN-exposed listeners (never on loopback-only listeners).
    public static func shouldAttachLanAuth(
        tag: String,
        listen: String,
        allowLan: Bool,
        username: String,
        password: String
    ) -> Bool {
        guard !username.isEmpty || !password.isEmpty else { return false }
        return allowLan || !isLoopbackListen(listen) || tag == "lan-in"
    }

    private static func parseValidPort(_ raw: String) -> Int? {
        guard !raw.isEmpty,
              raw.count <= 5,
              raw.first != "0",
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
    public var udpMapping: String?
    public var udpFiltering: String?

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
        case udpMapping = "udp_mapping"
        case udpFiltering = "udp_filtering"
    }

    public static let defaultMtu = 1500
    public static let validMtuRange = 68...65535
    public static let validUdpMappings: Set<String> = [
        "endpoint-independent",
        "address-dependent",
        "address-port-dependent",
    ]

    /// Normalizes MTU values (`0` and out-of-range values map to `defaultMtu` = `1500`).
    public static func normalizeMtu(_ raw: Int) -> Int {
        validMtuRange.contains(raw) ? raw : defaultMtu
    }

    /// Normalizes optional `udp_mapping` string; returns `nil` for empty/nil, or throws on unsupported values.
    public static func normalizedUdpMapping(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        return validUdpMappings.contains(trimmed) ? trimmed : nil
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
        mtu: Int = AppleHostInboundConfig.defaultMtu,
        inet4Address: String = "",
        inet6Address: String = "",
        autoRoute: Bool = false,
        strictRoute: Bool = false,
        routeExcludePrivate: Bool = true,
        routeExclude: [String] = [],
        udpMapping: String? = nil,
        udpFiltering: String? = nil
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
        self.mtu = Self.normalizeMtu(mtu)
        self.inet4Address = inet4Address
        self.inet6Address = inet6Address
        self.autoRoute = autoRoute
        self.strictRoute = strictRoute
        self.routeExcludePrivate = routeExcludePrivate
        self.routeExclude = routeExclude
        self.udpMapping = udpMapping?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.udpFiltering = udpFiltering?.trimmingCharacters(in: .whitespacesAndNewlines)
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
        let rawMtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? Self.defaultMtu
        guard (0...65535).contains(rawMtu) else {
            throw DecodingError.dataCorruptedError(
                forKey: .mtu,
                in: c,
                debugDescription: "host inbound mtu out of range (0...65535): \(rawMtu)"
            )
        }
        // Migrate previously accepted stored MTUs (0 or < 68) safely to default 1500 so startup never locks out.
        let decodedMtu = Self.normalizeMtu(rawMtu)
        let rawUdpMapping = try c.decodeIfPresent(String.self, forKey: .udpMapping)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let decodedUdpMapping: String?
        if let rawUdpMapping, !rawUdpMapping.isEmpty {
            guard Self.validUdpMappings.contains(rawUdpMapping) else {
                throw DecodingError.dataCorruptedError(
                    forKey: .udpMapping,
                    in: c,
                    debugDescription: "invalid host inbound udp_mapping: \(rawUdpMapping)"
                )
            }
            decodedUdpMapping = rawUdpMapping
        } else {
            decodedUdpMapping = nil
        }
        let rawUdpFiltering = try c.decodeIfPresent(String.self, forKey: .udpFiltering)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let decodedUdpFiltering: String?
        if let rawUdpFiltering, !rawUdpFiltering.isEmpty {
            guard Self.validUdpMappings.contains(rawUdpFiltering) else {
                throw DecodingError.dataCorruptedError(
                    forKey: .udpFiltering,
                    in: c,
                    debugDescription: "invalid host inbound udp_filtering: \(rawUdpFiltering)"
                )
            }
            decodedUdpFiltering = rawUdpFiltering
        } else {
            decodedUdpFiltering = nil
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
        self.udpMapping = decodedUdpMapping
        self.udpFiltering = decodedUdpFiltering
    }

    public func encode(to encoder: Encoder) throws {
        func invalid(_ value: Any, key: CodingKeys, _ detail: String) -> EncodingError {
            var path = encoder.codingPath
            path.append(key)
            return EncodingError.invalidValue(value, EncodingError.Context(codingPath: path, debugDescription: detail))
        }
        let trimmedType = type.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedType.isEmpty else {
            throw invalid(type, key: .type, "host inbound missing required type")
        }
        let trimmedListen = listen.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedListen.isEmpty && AppleHostInboundValidation.parseListenEndpoint(trimmedListen) == nil {
            throw invalid(listen, key: .listen, "invalid host inbound listen endpoint: \(trimmedListen)")
        }
        let effectiveMtu = mtu == 0 ? Self.defaultMtu : mtu
        guard Self.validMtuRange.contains(effectiveMtu) else {
            throw invalid(mtu, key: .mtu, "host inbound mtu out of range (0 or 68...65535): \(mtu)")
        }
        let encodedUdpMapping: String?
        if let raw = udpMapping?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty {
            guard Self.validUdpMappings.contains(raw) else {
                throw invalid(raw, key: .udpMapping, "invalid host inbound udp_mapping: \(raw)")
            }
            encodedUdpMapping = raw
        } else {
            encodedUdpMapping = nil
        }
        let encodedUdpFiltering: String?
        if let raw = udpFiltering?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !raw.isEmpty {
            guard Self.validUdpMappings.contains(raw) else {
                throw invalid(raw, key: .udpFiltering, "invalid host inbound udp_filtering: \(raw)")
            }
            encodedUdpFiltering = raw
        } else {
            encodedUdpFiltering = nil
        }
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(tag, forKey: .tag)
        try c.encode(trimmedType, forKey: .type)
        try c.encode(enabled, forKey: .enabled)
        if !trimmedListen.isEmpty { try c.encode(trimmedListen, forKey: .listen) }
        try c.encode(allowLan, forKey: .allowLan)
        if !username.isEmpty { try c.encode(username, forKey: .username) }
        if !password.isEmpty { try c.encode(password, forKey: .password) }
        if !interfaceName.isEmpty { try c.encode(interfaceName, forKey: .interfaceName) }
        if !deviceMode.isEmpty { try c.encode(deviceMode, forKey: .deviceMode) }
        try c.encode(effectiveMtu, forKey: .mtu)
        if !inet4Address.isEmpty { try c.encode(inet4Address, forKey: .inet4Address) }
        if !inet6Address.isEmpty { try c.encode(inet6Address, forKey: .inet6Address) }
        try c.encode(autoRoute, forKey: .autoRoute)
        try c.encode(strictRoute, forKey: .strictRoute)
        try c.encode(routeExcludePrivate, forKey: .routeExcludePrivate)
        if !routeExclude.isEmpty { try c.encode(routeExclude, forKey: .routeExclude) }
        if let encodedUdpMapping {
            try c.encode(encodedUdpMapping, forKey: .udpMapping)
        }
        if let encodedUdpFiltering {
            try c.encode(encodedUdpFiltering, forKey: .udpFiltering)
        }
    }
}
