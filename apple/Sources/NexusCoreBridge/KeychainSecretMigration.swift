import Foundation

/// Legacy v1 Keychain migration and credential-bearing URL detection helpers for `WorkspaceSecretVault`.
public extension WorkspaceSecretVault {
    /// Returns `true` when `raw` is a subscription URL that embeds credentials via userinfo
    /// (`user:pass@host`), query parameters (e.g. `?token=...`), or credential-like fragments.
    /// Already-vaulted `keychain://` references return `false`.
    static func isCredentialBearingURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !hasAnyKeychainScheme(trimmed) else { return false }

        if let components = URLComponents(string: trimmed) {
            if components.user != nil || components.password != nil {
                return true
            }
            if let query = components.percentEncodedQuery, !query.isEmpty {
                return true
            }
            if let fragment = components.percentEncodedFragment, !fragment.isEmpty {
                if fragment.contains("=") || isSensitiveHeaderName(fragment) {
                    return true
                }
            }
        }

        // Fallback lexical scan for URLs with unusual characters that URLComponents cannot parse.
        if let schemeRange = trimmed.range(of: "://") {
            let afterScheme = trimmed[schemeRange.upperBound...]
            let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
            let authority = afterScheme[..<authorityEnd]
            if authority.contains("@") {
                return true
            }
        }
        if let qIdx = trimmed.firstIndex(of: "?") {
            let afterQ = trimmed[trimmed.index(after: qIdx)...]
            let queryEnd = afterQ.firstIndex(of: "#") ?? afterQ.endIndex
            if !afterQ[..<queryEnd].isEmpty {
                return true
            }
        }
        return false
    }

    /// Exact legacy v1 Keychain account name used prior to `v2/` bound accounts for OpenVPN/mTLS fields.
    static func legacyV1Account(
        forOutboundID outboundID: String,
        protocolName: String,
        field: String
    ) -> String? {
        guard !outboundID.isEmpty else { return nil }
        switch field {
        case "tls.client_key_pem":
            return "\(outboundID).tls.client_key_pem"
        case "extra.ovpn_static_key_pem":
            return "\(outboundID).ovpn.static_key_pem"
        case "password":
            let proto = protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return proto == "openvpn-client" ? "\(outboundID).ovpn.password" : nil
        default:
            return nil
        }
    }

    /// Validates that `value` is the EXACT legacy v1 Keychain reference for `(outboundID, protocolName, field)`.
    internal static func verifiedLegacyV1Account(
        from value: String,
        outboundID: String,
        protocolName: String,
        field: String
    ) -> String? {
        guard let expected = legacyV1Account(
            forOutboundID: outboundID,
            protocolName: protocolName,
            field: field
        ),
              let account = accountName(from: value),
              account == expected
        else { return nil }
        return account
    }

    /// Returns `true` if any outbound in `doc` still references an unmigrated legacy v1 Keychain account.
    func hasLegacyV1References(in doc: WorkspaceDocument) -> Bool {
        for ob in doc.outbounds {
            var copy = ob
            let oid = ob.id
            let proto = ob.node.protocolName
            var found = false
            Self.visitCredentialFields(in: &copy) { field, val in
                if Self.verifiedLegacyV1Account(
                    from: val,
                    outboundID: oid,
                    protocolName: proto,
                    field: field
                ) != nil {
                    found = true
                }
            }
            if found { return true }
        }
        return false
    }

    /// Returns `true` if a persisted SQLite workspace needs migration (plaintext secrets or legacy v1 refs).
    func needsPersistenceMigration(in doc: WorkspaceDocument) -> Bool {
        hasPlaintextSecrets(in: doc) || hasLegacyV1References(in: doc)
    }

    /// Migrates plaintext secrets AND exact legacy v1 Keychain references from a trusted SQLite snapshot
    /// into fresh ownership-bound `v2/` Keychain accounts without mutating or deleting any legacy items
    /// until the caller commits SQLite. Rolls back newly staged accounts on any error.
    internal func migrateTrustedSQLiteDocument(
        _ doc: WorkspaceDocument
    ) throws -> (
        document: WorkspaceDocument,
        stagedAccounts: [String],
        referencedAccounts: Set<String>,
        retiredLegacyAccounts: Set<String>
    ) {
        var copy = doc
        var allStaged: [String] = []
        var allReferenced: Set<String> = []
        var retiredLegacy: Set<String> = []

        do {
            for idx in copy.outbounds.indices {
                var ob = copy.outbounds[idx]
                let outboundID = ob.id
                let proto = ob.node.protocolName
                try Self.visitCredentialFields(in: &ob) { field, current in
                    guard !current.isEmpty else { return }
                    if Self.hasAnyKeychainScheme(current) {
                        if let boundAcc = verifiedBoundAccount(
                            from: current,
                            ownerKind: .outbound,
                            ownerID: outboundID,
                            field: field
                        ) {
                            guard backing.loadSecret(account: boundAcc) != nil else {
                                throw WorkspaceSecretError.keychainSecretMissing(
                                    account: boundAcc,
                                    field: "\(outboundID).\(field)"
                                )
                            }
                            allReferenced.insert(boundAcc)
                            return
                        }
                        if let legacyAcc = Self.verifiedLegacyV1Account(
                            from: current,
                            outboundID: outboundID,
                            protocolName: proto,
                            field: field
                        ) {
                            guard let secret = backing.loadSecret(account: legacyAcc), !secret.isEmpty else {
                                throw WorkspaceSecretError.keychainSecretMissing(
                                    account: legacyAcc,
                                    field: "\(outboundID).\(field)"
                                )
                            }
                            let freshAccount = makeBoundAccount(
                                ownerKind: .outbound,
                                ownerID: outboundID,
                                field: field
                            )
                            guard backing.saveSecret(secret, account: freshAccount) else {
                                throw WorkspaceSecretError.keychainStoreFailed(account: freshAccount)
                            }
                            allStaged.append(freshAccount)
                            allReferenced.insert(freshAccount)
                            retiredLegacy.insert(legacyAcc)
                            current = Self.makeReference(account: freshAccount)
                            return
                        }
                        throw WorkspaceSecretError.untrustedKeychainReference(field: "\(outboundID).\(field)")
                    }
                    let freshAccount = makeBoundAccount(ownerKind: .outbound, ownerID: outboundID, field: field)
                    guard backing.saveSecret(current, account: freshAccount) else {
                        throw WorkspaceSecretError.keychainStoreFailed(account: freshAccount)
                    }
                    allStaged.append(freshAccount)
                    allReferenced.insert(freshAccount)
                    current = Self.makeReference(account: freshAccount)
                }
                copy.outbounds[idx] = ob
            }

            for idx in copy.subscriptions.indices {
                var sub = copy.subscriptions[idx]
                let subID = sub.id
                try Self.visitCredentialFields(in: &sub) { field, current in
                    try stageSingleField(
                        &current,
                        ownerKind: .subscription,
                        ownerID: subID,
                        field: field,
                        staged: &allStaged,
                        referenced: &allReferenced
                    )
                }
                copy.subscriptions[idx] = sub
            }

            for idx in copy.rawConfigs.indices {
                var rawCfg = copy.rawConfigs[idx]
                let rawID = rawCfg.id
                try Self.visitCredentialFields(in: &rawCfg) { field, current in
                    try stageSingleField(
                        &current,
                        ownerKind: .rawConfig,
                        ownerID: rawID,
                        field: field,
                        staged: &allStaged,
                        referenced: &allReferenced
                    )
                }
                copy.rawConfigs[idx] = rawCfg
            }

            return (copy, allStaged, allReferenced, retiredLegacy)
        } catch {
            deleteAccounts(allStaged)
            throw error
        }
    }
}
