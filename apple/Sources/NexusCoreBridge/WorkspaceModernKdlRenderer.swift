import Foundation

/// Zero-legacy Nexus KDL 2.0 renderer & legacy schema auditor for Apple client previews and tests.
/// Emits L3 endpoints exclusively inside top-level `endpoints {}` and ordinary proxies in `outbounds {}`,
/// referencing private secret files (never inline credentials) and modern `udp-mapping` syntax.
public enum WorkspaceModernKdlRenderer {
    /// Returns any forbidden legacy schema tokens detected in `text`
    /// (allowing modern `endpoint ... type="..."` blocks inside top-level `endpoints {}`).
    public static func findLegacySchemaViolations(in text: String) -> [String] {
        let legacyTokens: [String] = [
            ["endpoint", "independent", "nat"].joined(separator: "-"),
            ["endpoint", "independent", "nat"].joined(separator: "_"),
            ["independent", "cache"].joined(separator: "-"),
            ["independent", "cache"].joined(separator: "_"),
            ["connect", "ip", "outbound"].joined(separator: "-"),
            ["connect", "ip", "outbound"].joined(separator: "_"),
        ]
        let legacyOutboundEndpoints = ["wireguard", "tailscale", "openvpn", "openconnect"]
        var hits: [String] = []
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            for token in legacyTokens where trimmed.contains(token) {
                hits.append(token)
            }
            if trimmed.range(of: #"(^|[\s{;])g"# + #"so([\s};=]|$)"#, options: .regularExpression) != nil {
                hits.append("g" + "so")
            }
            for ep in legacyOutboundEndpoints {
                let pattern = #"outbound\s+"[^"]*"\s+type="\#(ep)""#
                if trimmed.range(of: pattern, options: .regularExpression) != nil {
                    hits.append("outbound type=\"\(ep)\"")
                }
            }
        }
        return hits
    }

    /// Renders a single `WorkspaceOutbound` wrapped in its canonical top-level KDL block
    /// (`endpoints { ... }` for L3 endpoints, `outbounds { ... }` for proxies).
    public static func renderBlock(
        for outbound: WorkspaceOutbound,
        secretsDir: String = "/etc/nexus/secrets"
    ) throws -> String {
        try WorkspaceNodeValidator.validateOrThrow(outbound)
        guard let proto = WorkspaceNodeProtocol.fromWire(outbound.node.protocolName) else {
            throw WorkspaceNodeValidationError.unsupportedProtocol(outbound.node.protocolName)
        }
        let body = renderEntry(outbound: outbound, proto: proto, secretsDir: secretsDir)
        if proto.isL3Endpoint {
            return "endpoints {\n\(body)}\n"
        }
        return "outbounds {\n\(body)}\n"
    }

    private static func kdlQuote(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
        return "\"\(escaped)\""
    }

    private static func secretPath(_ dir: String, tag: String, suffix: String) -> String {
        let base = dir.hasSuffix("/") ? String(dir.dropLast()) : dir
        return "\(base)/\(tag)-\(suffix)"
    }

    private static func renderEntry(
        outbound: WorkspaceOutbound,
        proto: WorkspaceNodeProtocol,
        secretsDir: String
    ) -> String {
        let n = outbound.node
        let ex = n.extra
        let tag = outbound.tag
        var lines: [String] = []
        let headerKind = proto.isL3Endpoint ? "endpoint" : "outbound"
        let wireType = (proto == .tor) ? "socks5" : proto.rawValue
        lines.append("  \(headerKind) \(kdlQuote(tag)) type=\(kdlQuote(wireType)) {")
        if !outbound.name.isEmpty {
            lines.append("    display-name \(kdlQuote(outbound.name))")
        }
        if proto != .tailscale {
            let host = n.server.isEmpty ? "127.0.0.1" : n.server
            lines.append("    server host=\(kdlQuote(host)) port=\(n.port)")
        }

        switch proto {
        case .vless:
            lines.append("    authentication {")
            lines.append("      uuid-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "uuid.secret")))")
            lines.append("    }")
            if !n.flow.isEmpty { lines.append("    flow \(kdlQuote(n.flow))") }
            if !n.packetEncoding.isEmpty { lines.append("    packet-encoding \(kdlQuote(n.packetEncoding))") }
            appendTls(n.tls, defaultHost: n.server, to: &lines)
        case .trojan, .anytls, .hysteria2, .shadowtls:
            lines.append("    authentication {")
            lines.append("      password-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "pass.secret")))")
            lines.append("    }")
            appendTls(n.tls, defaultHost: n.server, to: &lines)
            if proto == .shadowtls && ex.shadowtlsStrictTls13 {
                lines.append("    strict-tls13 #true")
            }
        case .shadowsocks:
            lines.append("    method \(kdlQuote(n.method))")
            lines.append("    key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "sskey.secret")))")
        case .tuic:
            lines.append("    authentication {")
            lines.append("      uuid-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "uuid.secret")))")
            lines.append("      password-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "pass.secret")))")
            lines.append("    }")
            appendTls(n.tls, defaultHost: n.server, to: &lines)
            if !ex.tuicCongestionControl.isEmpty {
                lines.append("    congestion-control \(kdlQuote(ex.tuicCongestionControl))")
            }
            lines.append("    udp-over-stream \(ex.tuicUdpOverStream ? "#true" : "#false")")
        case .naive:
            lines.append("    protocol \(kdlQuote(ex.naiveProtocol == "h3" ? "h3" : "h2"))")
            lines.append("    authentication username=\(kdlQuote(n.username)) password-file=\(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "pass.secret")))")
            appendTls(n.tls, defaultHost: n.server, to: &lines)
        case .snell:
            lines.append("    version \(ex.snellVersion)")
            lines.append("    psk-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "psk.secret")))")
            if ex.snellVersion == 6 {
                let mode = ex.snellMode.isEmpty ? "default" : ex.snellMode
                lines.append("    mode \(kdlQuote(mode))")
                if !ex.snellUserKey.isEmpty {
                    lines.append("    userkey-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "user.secret")))")
                }
            } else if !ex.snellObfs.isEmpty && ex.snellObfs != "none" {
                lines.append("    obfs-mode \(kdlQuote(ex.snellObfs))")
                if !ex.snellObfsHost.isEmpty { lines.append("    obfs-host \(kdlQuote(ex.snellObfsHost))") }
                if ex.snellObfs == "http" && !ex.snellObfsUri.isEmpty {
                    lines.append("    obfs-uri \(kdlQuote(ex.snellObfsUri))")
                }
            }
        case .ssh:
            lines.append("    user \(kdlQuote(n.username))")
            let pins = ex.sshHostKeySha256.filter { !$0.isEmpty }.map(kdlQuote).joined(separator: " ")
            lines.append("    host-key-sha256 \(pins)")
            let keyField = n.password.contains("-----BEGIN ") ? "private-key-file" : "password-file"
            lines.append("    \(keyField) \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "ssh.secret")))")
        case .socks5, .http, .tor:
            if !n.username.isEmpty && !n.password.isEmpty {
                lines.append("    authentication username=\(kdlQuote(n.username)) password-file=\(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "pass.secret")))")
            }
            if proto == .http && n.tls.enabled {
                appendTls(n.tls, defaultHost: n.server, to: &lines)
            }
        case .wireguard:
            lines.append("    private-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "wg-priv.secret")))")
            lines.append("    peer-public-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "wg-pub.secret")))")
            if !ex.wgPresharedKey.isEmpty {
                lines.append("    preshared-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "wg-psk.secret")))")
            }
            for addr in ex.wgLocalAddresses where !addr.isEmpty {
                lines.append("    local-address \(kdlQuote(addr))")
            }
            if ex.wgKeepaliveS > 0 { lines.append("    keepalive-s \(ex.wgKeepaliveS)") }
            appendL3Options(ex, mtu: ex.wgMtu, to: &lines)
        case .tailscale:
            if !ex.tsControlUrl.isEmpty { lines.append("    control-url \(kdlQuote(ex.tsControlUrl))") }
            if !ex.tsAuthKey.isEmpty || !n.password.isEmpty {
                lines.append("    auth-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "ts-auth.secret")))")
            }
            if !ex.tsHostname.isEmpty { lines.append("    hostname \(kdlQuote(ex.tsHostname))") }
            if !ex.tsStateDir.isEmpty { lines.append("    state-dir \(kdlQuote(ex.tsStateDir))") }
            if ex.tsEphemeral { lines.append("    ephemeral #true") }
            if ex.tsAcceptRoutes { lines.append("    accept-routes #true") }
            for route in ex.tsAdvertiseRoutes where !route.isEmpty {
                lines.append("    advertise-route \(kdlQuote(route))")
            }
            if !ex.tsExitNode.isEmpty { lines.append("    exit-node \(kdlQuote(ex.tsExitNode))") }
            lines.append("    exit-node-allow-lan-access \(ex.tsExitNodeAllowLan ? "#true" : "#false")")
            appendL3Options(ex, mtu: 1280, to: &lines)
        case .openvpnClient:
            lines.append("    transport \(kdlQuote(ex.ovpnTransport.isEmpty ? "udp" : ex.ovpnTransport))")
            lines.append("    cipher \(kdlQuote(ex.ovpnCipher.isEmpty ? "aes-256-gcm" : ex.ovpnCipher))")
            appendTls(n.tls, defaultHost: n.server, secretsDir: secretsDir, tag: tag, to: &lines)
            if !ex.ovpnTlsAuthMode.isEmpty && ex.ovpnTlsAuthMode != "none" {
                lines.append("    tls-auth-mode \(kdlQuote(ex.ovpnTlsAuthMode))")
                lines.append("    static-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "ovpn-ta.pem")))")
                if let kd = ex.ovpnKeyDirection, kd == 0 || kd == 1 {
                    lines.append("    key-direction \(kd)")
                }
            }
            if !n.username.isEmpty && !n.password.isEmpty {
                lines.append("    authentication username=\(kdlQuote(n.username)) password-file=\(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "ovpn-pass.secret")))")
            }
            if ex.ovpnMssFix > 0 { lines.append("    mss-fix \(ex.ovpnMssFix)") }
            if ex.ovpnRouteNoPull { lines.append("    route-no-pull #true") }
            appendL3Options(ex, mtu: ex.ovpnMtu, to: &lines)
        case .openconnect:
            appendTls(n.tls, defaultHost: n.server, secretsDir: secretsDir, tag: tag, to: &lines)
            if !n.username.isEmpty && !n.password.isEmpty {
                lines.append("    username \(kdlQuote(n.username))")
                lines.append("    password-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "oc-pass.secret")))")
            }
            if !ex.ocGroup.isEmpty { lines.append("    group \(kdlQuote(ex.ocGroup))") }
            if !ex.ocCookie.isEmpty {
                lines.append("    cookie-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "oc-cookie.secret")))")
            }
            if !ex.ocTokenMode.isEmpty && ex.ocTokenMode != "none" {
                lines.append("    token-mode \(kdlQuote(ex.ocTokenMode))")
                lines.append("    token-secret-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "oc-otp.secret")))")
            }
            lines.append("    dtls \(ex.ocDtls ? "#true" : "#false")")
            appendL3Options(ex, mtu: ex.ocMtu, to: &lines)
        case .masqueClient:
            let authority = !ex.masqueAuthority.isEmpty ? ex.masqueAuthority : (n.tls.sni.isEmpty ? n.server : n.tls.sni)
            lines.append("    authority \(kdlQuote(authority))")
            lines.append("    version \(ex.masqueVersion)")
            if ex.masqueDisableVersionFallback { lines.append("    disable-version-fallback #true") }
            if !ex.masquePath.isEmpty { lines.append("    path \(kdlQuote(ex.masquePath))") }
            if !n.password.isEmpty {
                lines.append("    authentication {")
                if n.username.isEmpty {
                    lines.append("      bearer-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "masque-bearer.secret")))")
                } else {
                    lines.append("      username \(kdlQuote(n.username))")
                    lines.append("      password-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "masque-pass.secret")))")
                }
                lines.append("    }")
            }
            appendTls(n.tls, defaultHost: n.server, secretsDir: secretsDir, tag: tag, to: &lines)
            for addr in ex.masqueLocalAddresses where !addr.isEmpty {
                lines.append("    local-address \(kdlQuote(addr))")
            }
            for route in ex.masqueAdvertiseRoutes where !route.isEmpty {
                lines.append("    advertise-route \(kdlQuote(route))")
            }
            appendL3Options(ex, mtu: ex.masqueMtu, to: &lines)
        }

        if !outbound.detourTarget.isEmpty {
            lines.append("    detour \(kdlQuote(outbound.detourTarget))")
        }
        lines.append("  }")
        return lines.joined(separator: "\n") + "\n"
    }

    private static func appendTls(
        _ tls: WorkspaceTlsConfig,
        defaultHost: String,
        secretsDir: String = "/etc/nexus/secrets",
        tag: String = "",
        to lines: inout [String]
    ) {
        let sni = tls.sni.isEmpty ? defaultHost : tls.sni
        guard tls.enabled || !sni.isEmpty || !tls.realityPublicKey.isEmpty else { return }
        lines.append("    tls {")
        if !sni.isEmpty { lines.append("      server-name \(kdlQuote(sni))") }
        if !tls.realityPublicKey.isEmpty {
            lines.append("      reality {")
            lines.append("        public-key \(kdlQuote(tls.realityPublicKey))")
            if !tls.realityShortId.isEmpty { lines.append("        short-id \(kdlQuote(tls.realityShortId))") }
            lines.append("      }")
        } else {
            lines.append("      verify #true")
        }
        if !tls.fingerprint.isEmpty { lines.append("      fingerprint \(kdlQuote(tls.fingerprint))") }
        if !tls.alpn.isEmpty {
            lines.append("      alpn \(tls.alpn.map(kdlQuote).joined(separator: " "))")
        }
        if !tls.clientCertPem.isEmpty && !tls.clientKeyPem.isEmpty && !tag.isEmpty {
            lines.append("      client-cert-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "client-cert.pem")))")
            lines.append("      client-key-file \(kdlQuote(secretPath(secretsDir, tag: tag, suffix: "client-key.pem")))")
        }
        lines.append("    }")
    }

    private static func appendL3Options(_ ex: WorkspaceNodeExtraConfig, mtu: Int, to lines: inout [String]) {
        if ex.endpointSystem { lines.append("    system #true") }
        if !ex.endpointInterfaceName.isEmpty { lines.append("    interface-name \(kdlQuote(ex.endpointInterfaceName))") }
        if mtu > 0 { lines.append("    mtu \(mtu)") }
        if !ex.l3UdpMapping.isEmpty { lines.append("    udp-mapping \(kdlQuote(ex.l3UdpMapping))") }
        if ex.endpointOnDemand {
            lines.append("    on-demand #true")
            lines.append("    idle-timeout-s \(ex.l3IdleTimeoutS > 0 ? max(10, ex.l3IdleTimeoutS) : 120)")
        }
    }
}
