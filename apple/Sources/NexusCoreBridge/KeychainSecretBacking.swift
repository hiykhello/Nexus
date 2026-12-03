import Foundation

public enum WorkspaceSecretError: Error, LocalizedError, Sendable, Equatable {
    case keychainStoreFailed(account: String)
    case keychainSecretMissing(account: String, field: String)
    case untrustedKeychainReference(field: String)

    public var errorDescription: String? {
        switch self {
        case .keychainStoreFailed(let account):
            return "无法将敏感凭据写入钥匙串（\(account)），已中止明文落盘"
        case .keychainSecretMissing(_, let field):
            return "钥匙串中缺少所需凭据（\(field)），请重新填写凭据后再应用配置"
        case .untrustedKeychainReference(let field):
            return "检测到不受信任或归属不匹配的钥匙串引用（\(field)），已拒绝"
        }
    }
}

/// Thread-safe storage backend for opaque Keychain secret references stored in SQLite JSON.
public protocol WorkspaceSecretBacking: Sendable {
    func saveSecret(_ value: String, account: String) -> Bool
    func loadSecret(account: String) -> String?
    func deleteSecret(account: String)
}

/// Production Keychain-backed secret store wrapping `KeychainTokenStore`.
public struct KeychainSecretBacking: WorkspaceSecretBacking, Sendable {
    public let service: String
    public let accessGroup: String?

    public init(
        service: String = "org.nexus.apple.workspace-secrets",
        accessGroup: String? = nil
    ) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func saveSecret(_ value: String, account: String) -> Bool {
        KeychainTokenStore(service: service, account: account, accessGroup: accessGroup)
            .saveToken(value)
    }

    public func loadSecret(account: String) -> String? {
        KeychainTokenStore(service: service, account: account, accessGroup: accessGroup)
            .loadToken()
    }

    public func deleteSecret(account: String) {
        KeychainTokenStore(service: service, account: account, accessGroup: accessGroup)
            .deleteToken()
    }
}

/// In-memory `Sendable` secret backing for deterministic headless unit tests.
public final class InMemorySecretBacking: WorkspaceSecretBacking, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: String] = [:]

    public init() {}

    public func saveSecret(_ value: String, account: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        storage[account] = value
        return true
    }

    public func loadSecret(account: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    public func deleteSecret(account: String) {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }

    public func allAccounts() -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(storage.keys)
    }
}

internal enum WorkspaceSecretOwnerKind: String, Sendable, Equatable {
    case outbound = "ob"
    case subscription = "sub"
    case rawConfig = "raw"
}

internal struct ParsedBoundKeychainRef: Sendable, Equatable {
    let account: String
    let workspaceToken: String
    let ownerKind: WorkspaceSecretOwnerKind
    let ownerID: String
    let field: String
    let nonce: String
}

internal extension WorkspaceSecretVault {
    static func hexEncode(_ text: String) -> String {
        Data(text.utf8).map { String(format: "%02x", $0) }.joined()
    }

    static func hexDecode(_ hex: String) -> String? {
        let bytes = Array(hex.utf8)
        guard bytes.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count / 2)
        var i = 0
        while i < bytes.count {
            guard let hi = hexNibble(bytes[i]), let lo = hexNibble(bytes[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
            i += 2
        }
        return String(bytes: out, encoding: .utf8)
    }

    private static func hexNibble(_ b: UInt8) -> UInt8? {
        if (0x30...0x39).contains(b) { return b - 0x30 }
        if (0x61...0x66).contains(b) { return b - 0x61 + 10 }
        if (0x41...0x46).contains(b) { return b - 0x41 + 10 }
        return nil
    }
}
