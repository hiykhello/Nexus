import Foundation

public enum WorkspaceSecretError: Error, LocalizedError, Sendable, Equatable {
    case keychainStoreFailed(account: String)

    public var errorDescription: String? {
        switch self {
        case .keychainStoreFailed(let account):
            return "无法将敏感凭据写入钥匙串（\(account)），已中止明文落盘"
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

/// Externalizes OpenVPN/mTLS private keys, static keys (`tls-auth`/`tls-crypt`/`tls-crypt-v2`),
/// and OpenVPN passwords into Apple Keychain using opaque references in SQLite JSON, and redacts
/// sensitive secrets & Keychain refs before plaintext clipboard backups.
public struct WorkspaceSecretVault: Sendable {
    public static let referencePrefix = "keychain://org.nexus.apple.secrets/"

    private let backing: any WorkspaceSecretBacking

    public init(backing: any WorkspaceSecretBacking) {
        self.backing = backing
    }

    public static func live(accessGroup: String? = nil) -> WorkspaceSecretVault {
        WorkspaceSecretVault(backing: KeychainSecretBacking(accessGroup: accessGroup))
    }

    public static func isReference(_ value: String) -> Bool {
        value.hasPrefix(referencePrefix) && value.count > referencePrefix.count
    }

    public static func makeReference(account: String) -> String {
        referencePrefix + account
    }

    public static func accountName(from reference: String) -> String? {
        guard isReference(reference) else { return nil }
        return String(reference.dropFirst(referencePrefix.count))
    }

    public static func clientKeyAccount(outboundID: String) -> String {
        "\(outboundID).tls.client_key_pem"
    }

    public static func ovpnStaticKeyAccount(outboundID: String) -> String {
        "\(outboundID).ovpn.static_key_pem"
    }

    public static func ovpnPasswordAccount(outboundID: String) -> String {
        "\(outboundID).ovpn.password"
    }

    /// Moves plaintext OpenVPN/mTLS secrets out of `outbound` into Keychain and returns a copy
    /// carrying only opaque Keychain references. Also reports any newly written account names so
    /// callers can roll them back if SQLite commit fails.
    public func externalizeSecretsTrackingNewAccounts(
        in outbound: WorkspaceOutbound
    ) throws -> (outbound: WorkspaceOutbound, writtenAccounts: [String]) {
        guard outbound.kind == .protocol else { return (outbound, []) }
        var copy = outbound
        var written: [String] = []
        let outboundID = copy.id
        let isOvpn = copy.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "openvpn-client"

        func externalizeField(_ current: inout String, account: String) throws {
            guard !current.isEmpty, !Self.isReference(current) else { return }
            guard backing.saveSecret(current, account: account) else {
                for acc in written { backing.deleteSecret(account: acc) }
                throw WorkspaceSecretError.keychainStoreFailed(account: account)
            }
            written.append(account)
            current = Self.makeReference(account: account)
        }

        try externalizeField(&copy.node.tls.clientKeyPem, account: Self.clientKeyAccount(outboundID: outboundID))
        try externalizeField(&copy.node.extra.ovpnStaticKeyPem, account: Self.ovpnStaticKeyAccount(outboundID: outboundID))
        if isOvpn {
            try externalizeField(&copy.node.password, account: Self.ovpnPasswordAccount(outboundID: outboundID))
        }
        return (copy, written)
    }

    public func externalizeSecrets(in outbound: WorkspaceOutbound) throws -> WorkspaceOutbound {
        try externalizeSecretsTrackingNewAccounts(in: outbound).outbound
    }

    public func externalizeSecretsTrackingNewAccounts(
        in doc: WorkspaceDocument
    ) throws -> (document: WorkspaceDocument, writtenAccounts: [String]) {
        var copy = doc
        var allWritten: [String] = []
        do {
            for idx in copy.outbounds.indices {
                let res = try externalizeSecretsTrackingNewAccounts(in: copy.outbounds[idx])
                copy.outbounds[idx] = res.outbound
                allWritten.append(contentsOf: res.writtenAccounts)
            }
            return (copy, allWritten)
        } catch {
            deleteAccounts(allWritten)
            throw error
        }
    }

    public func externalizeSecrets(in doc: WorkspaceDocument) throws -> WorkspaceDocument {
        try externalizeSecretsTrackingNewAccounts(in: doc).document
    }

    /// Resolves opaque Keychain references back to plaintext strictly in memory (e.g. for Core compose
    /// or encrypted E2EE sync envelopes). Never persists resolved plaintext to SQLite.
    public func resolveSecrets(in outbound: WorkspaceOutbound) -> WorkspaceOutbound {
        guard outbound.kind == .protocol else { return outbound }
        var copy = outbound

        func resolveField(_ current: inout String) {
            guard let account = Self.accountName(from: current),
                  let secret = backing.loadSecret(account: account)
            else { return }
            current = secret
        }

        resolveField(&copy.node.tls.clientKeyPem)
        resolveField(&copy.node.extra.ovpnStaticKeyPem)
        resolveField(&copy.node.password)
        return copy
    }

    public func resolveSecrets(in doc: WorkspaceDocument) -> WorkspaceDocument {
        var copy = doc
        copy.outbounds = copy.outbounds.map { resolveSecrets(in: $0) }
        return copy
    }

    public func deleteSecrets(forOutboundID outboundID: String) {
        backing.deleteSecret(account: Self.clientKeyAccount(outboundID: outboundID))
        backing.deleteSecret(account: Self.ovpnStaticKeyAccount(outboundID: outboundID))
        backing.deleteSecret(account: Self.ovpnPasswordAccount(outboundID: outboundID))
    }

    public func deleteAccounts(_ accounts: [String]) {
        for account in accounts {
            backing.deleteSecret(account: account)
        }
    }

    /// Strips sensitive OpenVPN/mTLS private keys, static keys, OpenVPN passwords, and all opaque
    /// Keychain references so plaintext clipboard Export Backup never leaks credentials or local refs.
    public static func redactSensitiveSecrets(in doc: WorkspaceDocument) -> WorkspaceDocument {
        var copy = doc
        copy.outbounds = copy.outbounds.map { ob in
            var redacted = ob
            let proto = redacted.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            redacted.node.tls.clientKeyPem = ""
            redacted.node.extra.ovpnStaticKeyPem = ""
            if proto == "openvpn-client" || isReference(redacted.node.password) {
                redacted.node.password = ""
            }
            if isReference(redacted.node.extra.wgPresharedKey) { redacted.node.extra.wgPresharedKey = "" }
            if isReference(redacted.node.extra.tsAuthKey) { redacted.node.extra.tsAuthKey = "" }
            if isReference(redacted.node.extra.ocCookie) { redacted.node.extra.ocCookie = "" }
            if isReference(redacted.node.extra.ocTokenSecret) { redacted.node.extra.ocTokenSecret = "" }
            if isReference(redacted.node.extra.snellUserKey) { redacted.node.extra.snellUserKey = "" }
            if isReference(redacted.node.extra.hy2SalamanderPassword) { redacted.node.extra.hy2SalamanderPassword = "" }
            return redacted
        }
        return copy
    }
}
