import Foundation

public enum WorkspaceNodeValidationError: Error, LocalizedError, Sendable, Equatable {
    case emptyName
    case unsupportedProtocol(String)
    case missingServer
    case invalidPort(Int)
    case missingCredential(String)
    case invalidField(field: String, detail: String)
    case detourCycle

    public var errorDescription: String? {
        switch self {
        case .emptyName:
            return "节点或端点名称不能为空"
        case .unsupportedProtocol(let proto):
            return "不支持或已移除的协议：\(proto)"
        case .missingServer:
            return "服务器地址不能为空"
        case .invalidPort(let port):
            return "端口必须在 1...65535 之间（当前：\(port)）"
        case .missingCredential(let detail):
            return "缺少必需凭据：\(detail)"
        case .invalidField(let field, let detail):
            return "\(field) 无效：\(detail)"
        case .detourCycle:
            return "前置代理配置形成环路"
        }
    }
}

/// Validates manual proxy nodes and L3 endpoints against Nexus Core's strict zero-legacy schema rules.
public enum WorkspaceNodeValidator {
    public static func validate(
        _ outbound: WorkspaceOutbound,
        in workspace: WorkspaceDocument? = nil
    ) -> [WorkspaceNodeValidationError] {
        var issues: [WorkspaceNodeValidationError] = []
        if outbound.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append(.emptyName)
        }
        if outbound.kind == .customKdl {
            if outbound.customKdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.invalidField(field: "custom_kdl", detail: "自定义配置不能为空"))
            }
            return issues
        }
        let rawProto = outbound.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if WorkspaceNodeProtocol.removedLegacyProtocols.contains(rawProto) {
            issues.append(.unsupportedProtocol(rawProto))
            return issues
        }
        guard let proto = WorkspaceNodeProtocol.fromWire(rawProto) else {
            issues.append(.unsupportedProtocol(rawProto.isEmpty ? "<empty>" : rawProto))
            return issues
        }
        let n = outbound.node
        let server = n.server.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasWgMultiPeers = (proto == .wireguard && !n.extra.wgPeers.isEmpty)
        if proto.requiresServerEndpoint && !hasWgMultiPeers {
            if server.isEmpty { issues.append(.missingServer) }
            if !(1...65535).contains(n.port) { issues.append(.invalidPort(n.port)) }
        } else if proto == .tor, !(1...65535).contains(n.port) {
            issues.append(.invalidPort(n.port))
        }

        validateProtocolFields(proto: proto, node: n, issues: &issues)

        if proto.isL3Endpoint {
            let mapping = n.extra.l3UdpMapping.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !mapping.isEmpty && !AppleHostInboundConfig.validUdpMappings.contains(mapping) {
                issues.append(.invalidField(field: "udp-mapping", detail: mapping))
            }
            if n.extra.endpointOnDemand && !outbound.detourTarget.isEmpty {
                issues.append(.invalidField(field: "on-demand", detail: "不可与前置代理同时启用"))
            }
        }
        if let workspace, !outbound.detourTarget.isEmpty,
           workspace.wouldCreateDetourCycle(outboundId: outbound.id, targetId: outbound.detourTarget) {
            issues.append(.detourCycle)
        }
        return issues
    }

    public static func validateOrThrow(
        _ outbound: WorkspaceOutbound,
        in workspace: WorkspaceDocument? = nil
    ) throws {
        if let first = validate(outbound, in: workspace).first {
            throw first
        }
    }

    private static func validateProtocolFields(
        proto: WorkspaceNodeProtocol,
        node n: WorkspaceNodeConfig,
        issues: inout [WorkspaceNodeValidationError]
    ) {
        let ex = n.extra
        switch proto {
        case .vless:
            if n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && n.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("VLESS UUID"))
            }
        case .trojan, .anytls, .hysteria2, .shadowtls:
            if n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("\(proto.displayTitle) 密码"))
            }
        case .shadowsocks:
            if !WorkspaceNodeProtocol.supportedSs2022Methods.contains(n.method) {
                issues.append(.invalidField(field: "method", detail: "仅支持 Shadowsocks 2022 加密算法"))
            }
            if n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("Shadowsocks 2022 密钥"))
            }
        case .tuic:
            if n.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("TUIC UUID 与密码"))
            }
        case .naive:
            if n.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("NaiveProxy 用户名与密码"))
            }
        case .snell:
            validateSnell(node: n, issues: &issues)
        case .ssh:
            if n.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("SSH 用户名与密码/私钥"))
            }
            if ex.sshHostKeySha256.filter({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }).isEmpty {
                issues.append(.missingCredential("SSH host-key-sha256 指纹"))
            }
        case .socks5, .http:
            if n.username.isEmpty != n.password.isEmpty {
                issues.append(.invalidField(field: "authentication", detail: "用户名与密码必须同时填写或留空"))
            }
        case .tor:
            break
        case .wireguard:
            if n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("WireGuard 私钥"))
            }
            if !ex.wgPeers.isEmpty {
                for (idx, peer) in ex.wgPeers.enumerated() {
                    if peer.server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || !(1...65535).contains(peer.port)
                        || peer.publicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        issues.append(.invalidField(field: "wg_peers[\(idx)]", detail: "对端缺少 server、有效 port 或 public_key"))
                    }
                }
            } else if ex.wgPeerPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("WireGuard 对端公钥"))
            }
            if ex.wgListenPort < 0 || ex.wgListenPort > 65535 {
                issues.append(.invalidField(field: "wg_listen_port", detail: "监听端口必须为 0...65535"))
            }
            if ex.wgLocalAddresses.filter({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }).isEmpty {
                issues.append(.invalidField(field: "local-address", detail: "至少需要一个隧道本地地址"))
            }
            if !(68...1500).contains(ex.wgMtu) {
                issues.append(.invalidField(field: "mtu", detail: "WireGuard MTU 必须为 68...1500"))
            }
        case .tailscale:
            let ctrl = ex.tsControlUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            if !ctrl.isEmpty && !ctrl.hasPrefix("https://") && !ctrl.hasPrefix("http://") {
                issues.append(.invalidField(field: "control-url", detail: "必须以 https:// 或 http:// 开头"))
            }
        case .openvpnClient:
            validateOpenVpnClient(node: n, issues: &issues)
        case .openconnect:
            validateOpenConnect(node: n, issues: &issues)
        case .masqueClient:
            if !(1...3).contains(ex.masqueVersion) {
                issues.append(.invalidField(field: "version", detail: "MASQUE 版本必须为 1、2 或 3"))
            }
            let p = ex.masquePath.trimmingCharacters(in: .whitespacesAndNewlines)
            if !p.isEmpty && !p.hasPrefix("/") {
                issues.append(.invalidField(field: "path", detail: "MASQUE path 必须以 / 开头"))
            }
            if !(1280...1500).contains(ex.masqueMtu) {
                issues.append(.invalidField(field: "mtu", detail: "MASQUE MTU 必须为 1280...1500"))
            }
        }
    }

    private static func validateSnell(node n: WorkspaceNodeConfig, issues: inout [WorkspaceNodeValidationError]) {
        let ex = n.extra
        if n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append(.missingCredential("Snell PSK"))
        }
        if ex.snellVersion != 4 && ex.snellVersion != 6 {
            issues.append(.invalidField(field: "version", detail: "Snell 出站仅支持版本 4 或 6"))
        }
        let obfs = ex.snellObfs.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let mode = ex.snellMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if ex.snellVersion == 6 {
            if !obfs.isEmpty && obfs != "none" {
                issues.append(.invalidField(field: "obfs-mode", detail: "Snell v6 不支持 obfs-mode"))
            }
            if !mode.isEmpty && !["default", "unshaped", "unsafe-raw"].contains(mode) {
                issues.append(.invalidField(field: "mode", detail: "仅支持 default / unshaped / unsafe-raw"))
            }
        } else {
            if !obfs.isEmpty && !["none", "http", "tls"].contains(obfs) {
                issues.append(.invalidField(field: "obfs-mode", detail: "仅支持 none / http / tls"))
            }
            if !mode.isEmpty && mode != "default" {
                issues.append(.invalidField(field: "mode", detail: "Snell mode 仅适用于版本 6"))
            }
        }
    }

    private static func validateOpenVpnClient(node n: WorkspaceNodeConfig, issues: inout [WorkspaceNodeValidationError]) {
        let ex = n.extra
        let tr = ex.ovpnTransport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !tr.isEmpty && tr != "udp" && tr != "tcp" {
            issues.append(.invalidField(field: "transport", detail: "必须为 udp 或 tcp"))
        }
        let cip = ex.ovpnCipher.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !cip.isEmpty && !["aes-256-gcm", "aes-128-gcm", "chacha20-poly1305"].contains(cip) {
            issues.append(.invalidField(field: "cipher", detail: "仅支持 AEAD 算法（aes-256-gcm / aes-128-gcm / chacha20-poly1305）"))
        }
        let hasCert = !n.tls.clientCertPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasKey = !n.tls.clientKeyPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if hasCert != hasKey {
            issues.append(.invalidField(field: "mTLS", detail: "客户端证书与私钥必须同时提供"))
        }
        let authMode = ex.ovpnTlsAuthMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !authMode.isEmpty && authMode != "none" {
            if !["tls-auth", "tls-crypt", "tls-crypt-v2"].contains(authMode) {
                issues.append(.invalidField(field: "tls-auth-mode", detail: authMode))
            } else if ex.ovpnStaticKeyPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("OpenVPN 静态密钥（\(authMode)）"))
            }
        }
        if !(576...1500).contains(ex.ovpnMtu) {
            issues.append(.invalidField(field: "mtu", detail: "OpenVPN MTU 必须为 576...1500"))
        }
        if n.username.isEmpty != n.password.isEmpty {
            issues.append(.invalidField(field: "authentication", detail: "OpenVPN 用户名与密码必须同时填写"))
        }
        for (idx, pf) in ex.ovpnPullFilters.enumerated() {
            let act = pf.action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !["accept", "ignore", "reject"].contains(act) {
                issues.append(.invalidField(field: "ovpn_pull_filters[\(idx)].action", detail: pf.action))
            }
            if pf.prefix.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.invalidField(field: "ovpn_pull_filters[\(idx)].prefix", detail: "pull-filter 前缀不能为空"))
            }
        }
    }

    private static func validateOpenConnect(node n: WorkspaceNodeConfig, issues: inout [WorkspaceNodeValidationError]) {
        let ex = n.extra
        let hasCookie = !ex.ocCookie.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasUserPass = !n.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !n.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasClientCert = !n.tls.clientCertPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasClientKey = !n.tls.clientKeyPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if hasClientCert != hasClientKey {
            issues.append(.invalidField(field: "mTLS", detail: "客户端证书与私钥必须同时提供"))
        }
        if !hasCookie && !hasUserPass && !hasClientCert {
            issues.append(.missingCredential("OpenConnect 需提供 Cookie、用户名+密码或客户端证书"))
        }
        let tm = ex.ocTokenMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !tm.isEmpty && tm != "none" {
            if tm != "totp" && tm != "hotp" {
                issues.append(.invalidField(field: "token-mode", detail: "仅支持 totp 或 hotp"))
            } else if ex.ocTokenSecret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                issues.append(.missingCredential("OpenConnect OTP 密钥"))
            }
        }
        if !(576...1500).contains(ex.ocMtu) {
            issues.append(.invalidField(field: "mtu", detail: "OpenConnect MTU 必须为 576...1500"))
        }
    }
}
