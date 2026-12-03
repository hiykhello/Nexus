import Foundation

public enum OvpnImportError: Error, LocalizedError, Sendable, Equatable {
    case emptyInput
    case inputTooLarge(Int)
    case invalidUTF8
    case unsupportedDevice(String)
    case missingRemote
    case invalidRemote(String)
    case unsupportedCipher(String)
    case unclosedInlineBlock(String)
    case externalCaUnsupported(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput: return ".ovpn 配置内容为空"
        case .inputTooLarge(let n): return ".ovpn 配置超过大小上限（\(n) 字节）"
        case .invalidUTF8: return ".ovpn 文件不是有效的 UTF-8 文本"
        case .unsupportedDevice(let dev): return "仅支持 TUN 设备模式，不支持 \(dev)"
        case .missingRemote: return ".ovpn 缺少必需的 remote 服务器地址"
        case .invalidRemote(let line): return "无效的 remote 指令：\(line)"
        case .unsupportedCipher(let c): return "不支持的非 AEAD 加密算法：\(c)"
        case .unclosedInlineBlock(let tag): return "未闭合的内联块：<\(tag)>"
        case .externalCaUnsupported(let path):
            let suffix = path.isEmpty ? "" : "（\(path)）"
            return "不支持外部文件 CA 指令\(suffix)：请将 CA 证书内联为 <ca>...</ca> 块后重试"
        }
    }
}

public struct OvpnImportResult: Sendable, Equatable {
    public let outbound: WorkspaceOutbound
    public let warnings: [String]
    public let remoteCount: Int
    public let hasInlineCa: Bool
    public let hasInlineClientCert: Bool
    public let tlsAuthMode: String

    public init(
        outbound: WorkspaceOutbound,
        warnings: [String] = [],
        remoteCount: Int = 1,
        hasInlineCa: Bool = false,
        hasInlineClientCert: Bool = false,
        tlsAuthMode: String = "none"
    ) {
        self.outbound = outbound
        self.warnings = warnings
        self.remoteCount = remoteCount
        self.hasInlineCa = hasInlineCa
        self.hasInlineClientCert = hasInlineClientCert
        self.tlsAuthMode = tlsAuthMode
    }
}

/// Pure Swift 6 `.ovpn` profile parser aligned with `src/openvpn/ovpn_parser.cpp`.
/// Produces a canonical `openvpn-client` L3 endpoint `WorkspaceOutbound` without external dependencies.
public enum OvpnImportParser {
    public static let maxInputBytes = 1024 * 1024

    /// Streams a user-selected `.ovpn` file with a hard byte cap BEFORE buffering into memory.
    /// Designed to run off `@MainActor` (e.g. inside `Task.detached`).
    public static func readBoundedFile(
        at url: URL,
        maxBytes: Int = OvpnImportParser.maxInputBytes
    ) throws -> String {
        let limit = max(1, maxBytes)
        #if os(macOS) || os(iOS)
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        #endif

        if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
           let reportedSize = values.fileSize,
           reportedSize > limit {
            throw OvpnImportError.inputTooLarge(reportedSize)
        }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var buffer = Data()
        buffer.reserveCapacity(min(limit, 64 * 1024))
        let chunkSize = 16 * 1024
        while true {
            let remaining = limit - buffer.count
            let toRead = min(chunkSize, remaining + 1)
            let chunk = try handle.read(upToCount: toRead) ?? Data()
            if chunk.isEmpty { break }
            if buffer.count + chunk.count > limit {
                throw OvpnImportError.inputTooLarge(buffer.count + chunk.count)
            }
            buffer.append(chunk)
        }
        guard !buffer.isEmpty else {
            throw OvpnImportError.emptyInput
        }
        guard let text = String(data: buffer, encoding: .utf8) else {
            throw OvpnImportError.invalidUTF8
        }
        return text
    }

    public static func parse(
        _ rawText: String,
        suggestedName: String? = nil,
        existingIDs: Set<String> = [],
        secretVault: WorkspaceSecretVault? = nil
    ) throws -> OvpnImportResult {
        let byteCount = rawText.utf8.count
        guard byteCount > 0 else { throw OvpnImportError.emptyInput }
        guard byteCount <= maxInputBytes else { throw OvpnImportError.inputTooLarge(byteCount) }

        var remotes: [(host: String, port: Int, transport: String?)] = []
        var globalTransport = "udp"
        var cipher = ""
        var dataCiphers: [String] = []
        var keyDirection = -1
        var mtu = 1400
        var mssFix = 0
        var renegSec = 3600
        var routeNoPull = false
        var verifyX509Name = ""
        var peerFingerprints: [String] = []
        var requiresInlineCa = false
        var inlineBlocks: [String: String] = [:]
        var warnings: [String] = []

        let lines = rawText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)

        var idx = 0
        while idx < lines.count {
            let line = String(lines[idx]).trimmingCharacters(in: .whitespaces)
            idx += 1
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            // Inline PEM/key block: <ca> ... </ca>
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</"), line.count > 2 {
                let tag = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces).lowercased()
                let closing = "</\(tag)>"
                var bodyLines: [String] = []
                var closed = false
                while idx < lines.count {
                    let rawSub = String(lines[idx])
                    idx += 1
                    if rawSub.trimmingCharacters(in: .whitespaces).lowercased() == closing {
                        closed = true
                        break
                    }
                    bodyLines.append(rawSub)
                }
                guard closed else { throw OvpnImportError.unclosedInlineBlock(tag) }
                inlineBlocks[tag] = bodyLines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
                continue
            }

            let tokens = tokenize(line)
            guard let directive = tokens.first?.lowercased() else { continue }
            switch directive {
            case "remote":
                guard tokens.count >= 2 else { throw OvpnImportError.invalidRemote(line) }
                let host = tokens[1]
                let port: Int
                if tokens.count >= 3, let p = Int(tokens[2]), (1...65535).contains(p) {
                    port = p
                } else if tokens.count >= 3 {
                    throw OvpnImportError.invalidRemote(line)
                } else {
                    port = 1194
                }
                let tr = tokens.count >= 4 ? normalizeProto(tokens[3]) : nil
                remotes.append((host: host, port: port, transport: tr))
            case "proto":
                if tokens.count >= 2, let tr = normalizeProto(tokens[1]) {
                    globalTransport = tr
                }
            case "dev":
                if tokens.count >= 2 {
                    let dev = tokens[1].lowercased()
                    if dev.hasPrefix("tap") {
                        throw OvpnImportError.unsupportedDevice(tokens[1])
                    }
                }
            case "cipher":
                if tokens.count >= 2 {
                    guard let norm = normalizeCipher(tokens[1]) else {
                        throw OvpnImportError.unsupportedCipher(tokens[1])
                    }
                    cipher = norm
                }
            case "data-ciphers":
                if tokens.count >= 2 {
                    let list = tokens[1].split(separator: ":").compactMap { normalizeCipher(String($0)) }
                    if !list.isEmpty { dataCiphers = list }
                }
            case "key-direction":
                if tokens.count >= 2, let kd = Int(tokens[1]), kd == 0 || kd == 1 {
                    keyDirection = kd
                }
            case "tun-mtu":
                if tokens.count >= 2, let m = Int(tokens[1]), (576...1500).contains(m) {
                    mtu = m
                }
            case "mssfix":
                if tokens.count >= 2, let m = Int(tokens[1]), (576...1500).contains(m) {
                    mssFix = m
                }
            case "reneg-sec":
                if tokens.count >= 2, let r = Int(tokens[1]), (0...86400).contains(r) {
                    renegSec = r
                }
            case "route-nopull":
                routeNoPull = true
            case "verify-x509-name":
                if tokens.count >= 2 { verifyX509Name = tokens[1] }
            case "peer-fingerprint":
                if tokens.count >= 2 {
                    let hex = tokens[1].replacingOccurrences(of: ":", with: "").lowercased()
                    if hex.count == 64 { peerFingerprints.append(hex) }
                }
            case "ca":
                let arg = tokens.count >= 2 ? tokens[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
                if arg.lowercased() == "[inline]" {
                    requiresInlineCa = true
                } else {
                    throw OvpnImportError.externalCaUnsupported(arg)
                }
            case "comp-lzo", "compress":
                warnings.append("已忽略不安全的 OpenVPN 压缩指令 \(directive)")
            default:
                break
            }
        }

        guard let primary = remotes.first else { throw OvpnImportError.missingRemote }
        let effectiveTransport = primary.transport ?? globalTransport
        let effectiveCipher = !dataCiphers.isEmpty ? dataCiphers[0] : (cipher.isEmpty ? "aes-256-gcm" : cipher)

        var tlsAuthMode = "none"
        var staticKeyPem = ""
        if let v2 = inlineBlocks["tls-crypt-v2"], !v2.isEmpty {
            tlsAuthMode = "tls-crypt-v2"
            staticKeyPem = v2
        } else if let tc = inlineBlocks["tls-crypt"], !tc.isEmpty {
            tlsAuthMode = "tls-crypt"
            staticKeyPem = tc
        } else if let ta = inlineBlocks["tls-auth"], !ta.isEmpty {
            tlsAuthMode = "tls-auth"
            staticKeyPem = ta
        }

        var username = ""
        var password = ""
        if let authBlock = inlineBlocks["auth-user-pass"] {
            let authLines = authBlock.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            if authLines.count >= 2 {
                username = authLines[0].trimmingCharacters(in: .whitespacesAndNewlines)
                password = authLines[1].trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }

        let caPem = inlineBlocks["ca"] ?? ""
        if requiresInlineCa && caPem.isEmpty {
            throw OvpnImportError.externalCaUnsupported("[inline]")
        }
        let certPem = inlineBlocks["cert"] ?? ""
        let keyPem = inlineBlocks["key"] ?? ""
        let primaryHost = unbracketIPv6(primary.host)
        let cleanName = (suggestedName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = cleanName.isEmpty ? "OpenVPN \(primaryHost)" : cleanName
        let id = WorkspaceStore.newOutboundID(existing: existingIDs)

        // Include the primary remote FIRST in ovpn_remotes (Core prefers ovpn_remotes over server:port)
        // and bracket bare IPv6 hosts as `[addr]:port`.
        let allRemotes = remotes.map { formatRemoteEntry(host: $0.host, port: $0.port, transport: $0.transport) }
        let extra = WorkspaceNodeExtraConfig(
            ovpnTransport: effectiveTransport,
            ovpnCipher: effectiveCipher,
            ovpnDataCiphers: dataCiphers,
            ovpnTlsAuthMode: tlsAuthMode,
            ovpnStaticKeyPem: staticKeyPem,
            ovpnKeyDirection: keyDirection >= 0 ? keyDirection : nil,
            ovpnMtu: mtu,
            ovpnMssFix: mssFix,
            ovpnRouteNoPull: routeNoPull,
            ovpnRenegSec: renegSec,
            ovpnRemotes: allRemotes
        )
        let node = WorkspaceNodeConfig(
            protocolName: WorkspaceNodeProtocol.openvpnClient.rawValue,
            server: primaryHost,
            port: primary.port,
            username: username,
            password: password,
            tls: WorkspaceTlsConfig(
                enabled: true,
                sni: verifyX509Name.isEmpty ? primaryHost : verifyX509Name,
                caPem: caPem,
                certSha256: peerFingerprints,
                clientCertPem: certPem,
                clientKeyPem: keyPem
            ),
            extra: extra
        )
        let rawOutbound = WorkspaceOutbound(
            id: id,
            name: displayName,
            kind: .protocol,
            node: node
        )
        try WorkspaceNodeValidator.validateOrThrow(rawOutbound)
        let outbound: WorkspaceOutbound
        if let secretVault {
            outbound = try secretVault.externalizeSecrets(in: rawOutbound)
        } else {
            outbound = rawOutbound
        }
        return OvpnImportResult(
            outbound: outbound,
            warnings: warnings,
            remoteCount: remotes.count,
            hasInlineCa: !caPem.isEmpty,
            hasInlineClientCert: !certPem.isEmpty && !keyPem.isEmpty,
            tlsAuthMode: tlsAuthMode
        )
    }

    private static func unbracketIPv6(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count > 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    private static func formatRemoteEntry(host: String, port: Int, transport: String?) -> String {
        let formattedHost: String
        if host.hasPrefix("[") && host.hasSuffix("]") {
            formattedHost = host
        } else if host.contains(":") {
            formattedHost = "[\(host)]"
        } else {
            formattedHost = host
        }
        let trSuffix = transport.map { "/\($0)" } ?? ""
        return "\(formattedHost):\(port)\(trSuffix)"
    }

    private static func normalizeProto(_ raw: String) -> String? {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "udp" || lower == "udp4" || lower == "udp6" { return "udp" }
        if lower == "tcp" || lower == "tcp4" || lower == "tcp6"
            || lower == "tcp-client" || lower == "tcp4-client" || lower == "tcp6-client" {
            return "tcp"
        }
        return nil
    }

    private static func normalizeCipher(_ raw: String) -> String? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "aes-256-gcm": return "aes-256-gcm"
        case "aes-128-gcm": return "aes-128-gcm"
        case "chacha20-poly1305": return "chacha20-poly1305"
        default: return nil
        }
    }

    private static func tokenize(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escape = false
        for ch in line {
            if escape {
                current.append(ch)
                escape = false
                continue
            }
            if ch == "\\" && quote != "'" {
                escape = true
                continue
            }
            if let q = quote {
                if ch == q { quote = nil }
                else { current.append(ch) }
                continue
            }
            if ch == "\"" || ch == "'" {
                quote = ch
                continue
            }
            if ch == "#" || ch == ";" {
                break
            }
            if ch.isWhitespace {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { tokens.append(current) }
        return tokens
    }
}
