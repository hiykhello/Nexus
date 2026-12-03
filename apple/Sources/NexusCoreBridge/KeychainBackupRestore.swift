import Foundation

/// Describes an outbound profile restored from a redacted backup that requires user credential re-entry.
public struct WorkspaceCredentialReentryNotice: Sendable, Equatable {
    public let outboundID: String
    public let displayName: String
    public let missingFields: [String]

    public init(outboundID: String, displayName: String, missingFields: [String]) {
        self.outboundID = outboundID
        self.displayName = displayName
        self.missingFields = missingFields
    }
}

/// Result of preparing a backup JSON document for restore against the local workspace and Keychain vault.
public struct WorkspaceBackupRestoreResult: Sendable, Equatable {
    public let document: WorkspaceDocument
    public let preservedOutboundIDs: [String]
    public let profilesRequiringCredentialReentry: [WorkspaceCredentialReentryNotice]

    public init(
        document: WorkspaceDocument,
        preservedOutboundIDs: [String] = [],
        profilesRequiringCredentialReentry: [WorkspaceCredentialReentryNotice] = []
    ) {
        self.document = document
        self.preservedOutboundIDs = preservedOutboundIDs
        self.profilesRequiringCredentialReentry = profilesRequiringCredentialReentry
    }
}

public extension WorkspaceSecretVault {
    /// Rejects any external/untrusted `keychain://` references anywhere in an imported backup document.
    static func rejectExternalKeychainReferences(in doc: WorkspaceDocument) throws {
        for ob in doc.outbounds {
            var copy = ob
            try visitCredentialFields(in: &copy) { field, val in
                if hasAnyKeychainScheme(val) {
                    throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).\(field)")
                }
            }
            if hasAnyKeychainScheme(ob.node.username) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).username")
            }
            if hasAnyKeychainScheme(ob.node.tls.caPem) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).tls.ca_pem")
            }
            if hasAnyKeychainScheme(ob.node.tls.clientCertPem) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).tls.client_cert_pem")
            }
            if ob.kind == .customKdl && ob.customKdl.lowercased().contains("keychain://") {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).custom_kdl")
            }
        }
        for sub in doc.subscriptions {
            if hasAnyKeychainScheme(sub.url) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).url")
            }
            for (idx, u) in sub.moreUrls.enumerated() where hasAnyKeychainScheme(u) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).more_urls[\(idx)]")
            }
            for (k, v) in sub.requestHeaders where hasAnyKeychainScheme(v) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).request_headers[\(k)]")
            }
        }
    }

    /// Prepares a decoded backup document for restore:
    /// 1. Rejects ANY external/untrusted `keychain://` references in `incoming`.
    /// 2. Normalizes orphaned `raw_config:<missing-id>` active modes to `"workspace"`.
    /// 3. Preserves verified local Keychain refs for matching `(outboundID, field)` on verified same-device matches.
    /// 4. Detects and reports unmatched/incomplete credential-requiring profiles for explicit user re-entry.
    func prepareBackupRestore(
        incoming: WorkspaceDocument,
        existing: WorkspaceDocument
    ) throws -> WorkspaceBackupRestoreResult {
        try Self.rejectExternalKeychainReferences(in: incoming)

        var merged = incoming.normalizedForRestore()
        let existingOutboundsByID = Dictionary(uniqueKeysWithValues: existing.outbounds.map { ($0.id, $0) })
        let existingSubsByID = Dictionary(uniqueKeysWithValues: existing.subscriptions.map { ($0.id, $0) })

        var preservedOutboundIDs: [String] = []
        var reentryNotices: [WorkspaceCredentialReentryNotice] = []

        for idx in merged.outbounds.indices {
            var candidate = merged.outbounds[idx]
            guard candidate.kind == .protocol else { continue }
            var preservedAnyForOutbound = false

            if let local = existingOutboundsByID[candidate.id],
               Self.isVerifiedLocalProfileMatch(incoming: candidate, local: local) {
                let localRefMap = verifiedLocalFieldRefs(for: local)
                Self.visitCredentialFields(in: &candidate) { field, val in
                    // Multi-peer WireGuard PSKs are matched strictly by (server, port, publicKey) below.
                    guard !field.hasPrefix("extra.wg_peers."), val.isEmpty, let localRef = localRefMap[field] else { return }
                    val = localRef
                    preservedAnyForOutbound = true
                }
                // Match WireGuard multi-peer PSKs by stable (server, port, publicKey) identity.
                for peerIdx in candidate.node.extra.wgPeers.indices {
                    guard candidate.node.extra.wgPeers[peerIdx].presharedKey.isEmpty else { continue }
                    let peer = candidate.node.extra.wgPeers[peerIdx]
                    if let localPeerIdx = local.node.extra.wgPeers.firstIndex(where: {
                        Self.normalizeHost($0.server) == Self.normalizeHost(peer.server)
                            && $0.port == peer.port
                            && $0.publicKey == peer.publicKey
                    }) {
                        let localField = "extra.wg_peers.\(localPeerIdx).preshared_key"
                        let targetField = "extra.wg_peers.\(peerIdx).preshared_key"
                        if localPeerIdx == peerIdx, let ref = localRefMap[targetField] {
                            candidate.node.extra.wgPeers[peerIdx].presharedKey = ref
                            preservedAnyForOutbound = true
                        } else if let ref = localRefMap[localField],
                                  let acc = Self.accountName(from: ref),
                                  let secret = backing.loadSecret(account: acc), !secret.isEmpty {
                            candidate.node.extra.wgPeers[peerIdx].presharedKey = secret
                            preservedAnyForOutbound = true
                        }
                    }
                }
            }

            merged.outbounds[idx] = candidate
            if preservedAnyForOutbound {
                preservedOutboundIDs.append(candidate.id)
            }
            let missing = Self.detectMissingRequiredCredentials(in: candidate)
            if !missing.isEmpty {
                reentryNotices.append(WorkspaceCredentialReentryNotice(
                    outboundID: candidate.id,
                    displayName: candidate.displayName,
                    missingFields: missing
                ))
            }
        }

        for idx in merged.subscriptions.indices {
            var candidate = merged.subscriptions[idx]
            if let local = existingSubsByID[candidate.id],
               candidate.url.trimmingCharacters(in: .whitespacesAndNewlines) == local.url.trimmingCharacters(in: .whitespacesAndNewlines) {
                let localRefMap = verifiedLocalHeaderRefs(for: local)
                Self.visitCredentialFields(in: &candidate) { field, val in
                    guard val.isEmpty, let localRef = localRefMap[field] else { return }
                    val = localRef
                }
            }
            merged.subscriptions[idx] = candidate
        }

        return WorkspaceBackupRestoreResult(
            document: merged,
            preservedOutboundIDs: preservedOutboundIDs,
            profilesRequiringCredentialReentry: reentryNotices
        )
    }

    private func verifiedLocalFieldRefs(for outbound: WorkspaceOutbound) -> [String: String] {
        var copy = outbound
        let oid = outbound.id
        var map: [String: String] = [:]
        Self.visitCredentialFields(in: &copy) { field, val in
            guard let acc = verifiedBoundAccount(from: val, ownerKind: .outbound, ownerID: oid, field: field),
                  let secret = backing.loadSecret(account: acc), !secret.isEmpty
            else { return }
            map[field] = val
        }
        return map
    }

    private func verifiedLocalHeaderRefs(for sub: WorkspaceSubscriptionItem) -> [String: String] {
        var copy = sub
        let sid = sub.id
        var map: [String: String] = [:]
        Self.visitCredentialFields(in: &copy) { field, val in
            guard let acc = verifiedBoundAccount(from: val, ownerKind: .subscription, ownerID: sid, field: field),
                  let secret = backing.loadSecret(account: acc), !secret.isEmpty
            else { return }
            map[field] = val
        }
        return map
    }

    /// Ensures a redacted backup can only reuse local Keychain credentials when the profile identity
    /// (id, protocol, server, port, username, and mTLS cert) matches the existing local profile.
    private static func isVerifiedLocalProfileMatch(
        incoming: WorkspaceOutbound,
        local: WorkspaceOutbound
    ) -> Bool {
        guard incoming.id == local.id,
              incoming.kind == .protocol,
              local.kind == .protocol
        else { return false }
        let inProto = WorkspaceNodeProtocol.fromWire(incoming.node.protocolName)?.rawValue
            ?? incoming.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let locProto = WorkspaceNodeProtocol.fromWire(local.node.protocolName)?.rawValue
            ?? local.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard inProto == locProto,
              normalizeHost(incoming.node.server) == normalizeHost(local.node.server),
              incoming.node.port == local.node.port
        else { return false }
        if !incoming.node.username.isEmpty && incoming.node.username != local.node.username {
            return false
        }
        if !incoming.node.tls.clientCertPem.isEmpty && incoming.node.tls.clientCertPem != local.node.tls.clientCertPem {
            return false
        }
        if !incoming.node.extra.wgPeerPublicKey.isEmpty
            && incoming.node.extra.wgPeerPublicKey != local.node.extra.wgPeerPublicKey {
            return false
        }
        if !incoming.node.extra.tsControlUrl.isEmpty
            && incoming.node.extra.tsControlUrl != local.node.extra.tsControlUrl {
            return false
        }
        if !incoming.node.extra.ovpnRemotes.isEmpty
            && incoming.node.extra.ovpnRemotes != local.node.extra.ovpnRemotes {
            return false
        }
        if !incoming.node.extra.wgPeers.isEmpty {
            let localPeers = local.node.extra.wgPeers
            let allPeersVerified = incoming.node.extra.wgPeers.allSatisfy { inPeer in
                localPeers.contains {
                    normalizeHost($0.server) == normalizeHost(inPeer.server)
                        && $0.port == inPeer.port
                        && $0.publicKey == inPeer.publicKey
                }
            }
            if !allPeersVerified { return false }
        }
        return true
    }

    private static func normalizeHost(_ host: String) -> String {
        host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// Identifies profiles missing required or paired credentials after redacted backup restore.
    public static func detectMissingRequiredCredentials(in outbound: WorkspaceOutbound) -> [String] {
        guard outbound.kind == .protocol,
              let proto = WorkspaceNodeProtocol.fromWire(outbound.node.protocolName)
        else { return [] }
        let n = outbound.node
        let ex = n.extra
        var missing: [String] = []

        if !n.tls.clientCertPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && n.tls.clientKeyPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            missing.append("tls.client_key_pem")
        }

        switch proto {
        case .vless:
            if n.password.isEmpty && n.username.isEmpty { missing.append("password") }
        case .trojan, .anytls, .shadowsocks, .hysteria2, .snell, .shadowtls, .wireguard:
            if n.password.isEmpty { missing.append("password") }
        case .tuic, .naive, .ssh:
            if n.password.isEmpty { missing.append("password") }
        case .socks5, .http:
            if !n.username.isEmpty && n.password.isEmpty { missing.append("password") }
        case .openvpnClient:
            if !n.username.isEmpty && n.password.isEmpty { missing.append("password") }
            let mode = ex.ovpnTlsAuthMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !mode.isEmpty && mode != "none" && ex.ovpnStaticKeyPem.isEmpty {
                missing.append("extra.ovpn_static_key_pem")
            }
        case .openconnect:
            let hasCookie = !ex.ocCookie.isEmpty
            let hasUserPass = !n.username.isEmpty && !n.password.isEmpty
            let hasMtls = !n.tls.clientCertPem.isEmpty && !n.tls.clientKeyPem.isEmpty
            if !n.username.isEmpty && n.password.isEmpty {
                missing.append("password")
            } else if !hasCookie && !hasUserPass && !hasMtls {
                missing.append("password")
            }
            let tm = ex.ocTokenMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if (tm == "totp" || tm == "hotp") && ex.ocTokenSecret.isEmpty {
                missing.append("extra.oc_token_secret")
            }
        case .masqueClient:
            if !n.username.isEmpty && n.password.isEmpty { missing.append("password") }
        case .tor, .tailscale:
            break
        }
        return missing
    }
}
