import Foundation

/// Output of transparent v1 -> v2 workspace upgrade, matching `src/provider/workspace_upgrade.cpp`.
public struct WorkspaceV1UpgradeOutput: Sendable, Equatable {
    public let sourceSchemaVersion: Int
    public let workspace: WorkspaceDocument
    public let hostAutoDetectInterface: Bool?
    public let hostFindProcess: Bool?
    public let warnings: [String]
}

/// Pure Swift v1 -> v2 Workspace upgrader with exact semantic parity to Core `src/provider/workspace_upgrade.cpp`.
/// Used for atomic SQLite `user_version 1 -> 2` upgrades and as the SwiftPM fallback when C Core is not linked.
public enum WorkspaceV1Upgrader {
    internal static func upgrade(
        v1: LegacyV1WorkspaceDocument,
        activeProfileId: String,
        pinnedProfileIds: Set<String> = []
    ) -> WorkspaceV1UpgradeOutput {
        var warnings: [String] = []
        var usedIds = Set(v1.profiles.map(\.id).filter { !$0.isEmpty })
        var usedTags: Set<String> = ["direct", "block", "proxy"]
        let v1ById = Dictionary(v1.profiles.filter { !$0.id.isEmpty }.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let v1SubById = Dictionary(v1.subscriptions.filter { !$0.id.isEmpty }.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

        func allocateTag(prefix: String, baseId: String) -> String {
            var candidate = WorkspaceTagGenerator.makeCollisionFreeTag(prefix: prefix, id: baseId)
            var suffix = 2
            while !usedTags.insert(candidate).inserted {
                candidate = WorkspaceTagGenerator.makeCollisionFreeTag(prefix: prefix, id: "\(baseId)#\(suffix)")
                suffix += 1
            }
            return candidate
        }

        func allocateCloneId(_ base: String) -> String {
            var candidate = base
            var suffix = 2
            while !usedIds.insert(candidate).inserted {
                candidate = "\(base)_\(suffix)"
                suffix += 1
            }
            return candidate
        }

        func makeOutbound(
            from p: LegacyV1Profile,
            id: String,
            name: String,
            detour: String,
            subscriptionId: String,
            pinned: Bool,
            sortOrder: Int
        ) -> WorkspaceOutbound {
            let isCustom = (p.kind == "custom_outbound")
            return WorkspaceOutbound(
                id: id,
                tag: allocateTag(prefix: "ob_", baseId: id),
                name: name.isEmpty ? id : name,
                subscriptionId: subscriptionId,
                kind: isCustom ? .customKdl : .protocol,
                node: isCustom ? WorkspaceNodeConfig() : (p.node ?? WorkspaceNodeConfig()),
                customKdl: isCustom ? p.customOutboundKdl : "",
                detourTarget: detour,
                detourBroken: false,
                pinned: pinned,
                sortOrder: sortOrder
            )
        }

        // 1. Subscriptions
        let subscriptions: [WorkspaceSubscriptionItem] = v1.subscriptions.map { s in
            WorkspaceSubscriptionItem(
                id: s.id,
                name: s.remarks.isEmpty ? s.id : s.remarks,
                kind: .nodeList,
                fullConfigMode: "imported_graph",
                defaultDetourTarget: s.prevProfileId,
                defaultDetourBroken: false,
                includeRegex: s.includeRegex,
                excludeRegex: s.excludeRegex,
                url: s.url,
                moreUrls: s.moreUrls,
                enabled: s.enabled,
                autoUpdateMinutes: s.autoUpdateMinutes,
                userAgent: s.userAgent,
                requestHeaders: s.requestHeaders,
                usage: s.usage,
                updatedAtMs: s.updatedAtMs
            )
        }

        // 2. Migrate profiles -> outbounds / groups / raw_configs
        var outbounds: [WorkspaceOutbound] = []
        var groups: [WorkspaceGroup] = []
        var rawConfigs: [WorkspaceRawConfig] = []
        var activeConfigMode = "workspace"
        var obOrder = 0
        var grpOrder = 1

        for p in v1.profiles where !p.id.isEmpty {
            let disp = p.remarks.isEmpty ? p.id : p.remarks
            let isPinned = pinnedProfileIds.contains(p.id)

            if p.kind == "node" || p.kind == "custom_outbound" {
                let sub = p.subscriptionId.isEmpty ? nil : v1SubById[p.subscriptionId]
                let prevId = sub?.prevProfileId ?? ""
                let nextId = sub?.nextProfileId ?? ""
                if !nextId.isEmpty,
                   let nextProf = v1ById[nextId],
                   (nextProf.kind == "node" || nextProf.kind == "custom_outbound") {
                    let innerId = allocateCloneId("\(p.id)_mid")
                    outbounds.append(makeOutbound(
                        from: p,
                        id: innerId,
                        name: "\(disp) (hop)",
                        detour: prevId,
                        subscriptionId: "",
                        pinned: false,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                    outbounds.append(makeOutbound(
                        from: nextProf,
                        id: p.id,
                        name: disp,
                        detour: innerId,
                        subscriptionId: p.subscriptionId,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                } else {
                    outbounds.append(makeOutbound(
                        from: p,
                        id: p.id,
                        name: disp,
                        detour: prevId,
                        subscriptionId: p.subscriptionId,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                }
            } else if p.kind == "proxy_chain" {
                var visiting: Set<String> = [p.id]
                var flatHops: [LegacyV1Profile] = []
                let expandError = expandV1Chain(
                    byId: v1ById,
                    hopIds: p.proxyChain?.hopIds ?? [],
                    visiting: &visiting,
                    flatHops: &flatHops
                )
                let hopIdSet = Set(flatHops.map(\.id))
                let hasDup = hopIdSet.count != flatHops.count
                if let expandError {
                    warnings.append("v1 proxy_chain '\(p.id)' marked detour_broken: \(expandError)")
                    outbounds.append(WorkspaceOutbound(
                        id: p.id,
                        tag: allocateTag(prefix: "ob_", baseId: p.id),
                        name: disp,
                        detourBroken: true,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                } else if flatHops.isEmpty || hasDup {
                    let msg = hasDup ? "proxy_chain contains duplicate/cyclic hop" : "proxy_chain resolved to zero hops"
                    warnings.append("v1 proxy_chain '\(p.id)' marked detour_broken: \(msg)")
                    outbounds.append(WorkspaceOutbound(
                        id: p.id,
                        tag: allocateTag(prefix: "ob_", baseId: p.id),
                        name: disp,
                        detourBroken: true,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                } else if flatHops.count == 1 {
                    outbounds.append(makeOutbound(
                        from: flatHops[0],
                        id: p.id,
                        name: disp,
                        detour: "",
                        subscriptionId: p.subscriptionId,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                } else {
                    var prevHopId = flatHops[0].id
                    if flatHops.count > 2 {
                        for idx in 1..<(flatHops.count - 1) {
                            let hop = flatHops[idx]
                            let hopId = allocateCloneId("\(p.id)_h\(idx)")
                            let hopName = hop.remarks.isEmpty ? hopId : hop.remarks
                            outbounds.append(makeOutbound(
                                from: hop,
                                id: hopId,
                                name: hopName,
                                detour: prevHopId,
                                subscriptionId: "",
                                pinned: false,
                                sortOrder: obOrder
                            ))
                            obOrder += 1
                            prevHopId = hopId
                        }
                    }
                    // Final exit hop preserves chain's p.id so groups/routes/telemetry/ledger stay intact.
                    outbounds.append(makeOutbound(
                        from: flatHops[flatHops.count - 1],
                        id: p.id,
                        name: disp,
                        detour: prevHopId,
                        subscriptionId: p.subscriptionId,
                        pinned: isPinned,
                        sortOrder: obOrder
                    ))
                    obOrder += 1
                }
            } else if p.kind == "policy_group" {
                let pg = p.policyGroup ?? LegacyV1PolicyGroup()
                let strat = pg.strategy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let mode = (strat == "url-test" || strat == "fallback" || strat == "load-balance") ? strat : "selector"
                var filters: [WorkspaceGroupFilter] = []
                if !pg.dynamicSubId.isEmpty {
                    filters.append(WorkspaceGroupFilter(
                        subscriptionId: pg.dynamicSubId,
                        includeRegex: pg.includeRegex,
                        excludeRegex: pg.excludeRegex
                    ))
                }
                let probe = WorkspaceGroupProbe(
                    url: pg.probeUrl,
                    intervalMs: pg.probeIntervalMs > 0 ? pg.probeIntervalMs : 300_000,
                    timeoutMs: 5_000,
                    toleranceMs: pg.toleranceMs,
                    concurrency: 8,
                    idleTimeoutMs: 300_000
                )
                groups.append(WorkspaceGroup(
                    id: p.id,
                    tag: allocateTag(prefix: "grp_", baseId: p.id),
                    name: disp,
                    mode: mode,
                    staticMembers: pg.memberIds,
                    filters: filters,
                    probe: probe,
                    interruptExistConnections: pg.interruptExistConnections,
                    sortOrder: grpOrder
                ))
                grpOrder += 1
            } else if p.kind == "full_custom_kdl" {
                rawConfigs.append(WorkspaceRawConfig(
                    id: p.id,
                    name: disp,
                    subscriptionId: p.subscriptionId,
                    untrusted: !p.subscriptionId.isEmpty,
                    overrideDns: false,
                    kdl: p.fullCustomKdl
                ))
                if !activeProfileId.isEmpty && activeProfileId == p.id {
                    activeConfigMode = "raw_config:\(p.id)"
                }
            }
        }

        // 3. Seed canonical grp_proxy (tag="proxy", filters=[{subscription_id:"*"}])
        var canonicalProxy = WorkspaceGroup.canonicalProxy()
        if !activeProfileId.isEmpty && activeConfigMode == "workspace" {
            if groups.contains(where: { $0.id == activeProfileId && $0.id != WorkspaceDocument.canonicalProxyGroupId }) {
                canonicalProxy.staticMembers.insert(activeProfileId, at: 0)
                canonicalProxy.selectedTarget = activeProfileId
            } else if outbounds.contains(where: { $0.id == activeProfileId }) {
                canonicalProxy.selectedTarget = activeProfileId
            }
        } else if let firstOb = outbounds.first, activeConfigMode == "workspace" {
            canonicalProxy.selectedTarget = firstOb.id
        }
        groups.removeAll { $0.id == WorkspaceDocument.canonicalProxyGroupId }
        groups.insert(canonicalProxy, at: 0)

        // 4. Migrate routing_profiles -> routing_schemes (drop unmodified global/direct presets; hoist host flags)
        var v1ActiveRpId = ""
        var hostAutoDetect: Bool?
        var hostFindProcess: Bool?
        for rp in v1.routingProfiles where rp.isActive {
            v1ActiveRpId = rp.id
            if rp.autoDetectInterface { hostAutoDetect = true }
            if rp.findProcess { hostFindProcess = true }
            break
        }
        func isUnmodifiedPreset(_ rp: LegacyV1RoutingProfile) -> Bool {
            let idLower = rp.id.lowercased()
            let defLower = rp.defaultOutbound.lowercased()
            return rp.rules.isEmpty
                && ((idLower == "global" && (defLower == "proxy" || defLower.isEmpty))
                    || (idLower == "direct" && defLower == "direct"))
        }
        let nonPresetCount = v1.routingProfiles.filter { !isUnmodifiedPreset($0) }.count
        var schemes: [WorkspaceRoutingScheme] = []
        for rp in v1.routingProfiles {
            if nonPresetCount > 0 && isUnmodifiedPreset(rp) { continue }
            let schemeId = rp.id.isEmpty ? "rs_default" : rp.id
            let schemeRules: [WorkspaceRoutingRule] = rp.rules.map { r in
                let target: String
                switch r.targetType.lowercased() {
                case "direct": target = "direct"
                case "block": target = "block"
                case "profile_id" where !r.targetProfileId.isEmpty: target = r.targetProfileId
                default: target = WorkspaceDocument.canonicalProxyGroupId
                }
                return WorkspaceRoutingRule(
                    id: r.id,
                    enabled: r.enabled,
                    locked: r.locked,
                    scope: r.scope,
                    target: target,
                    domains: r.domains,
                    ips: r.ips,
                    ruleSets: r.ruleSets,
                    ports: r.ports,
                    networks: r.networks,
                    protocols: r.protocols,
                    desktopProcess: r.desktopProcess,
                    androidPackages: r.androidPackages,
                    tlsFragment: r.tlsFragment
                )
            }
            let rawDefault = rp.defaultOutbound.trimmingCharacters(in: .whitespacesAndNewlines)
            let normDefault: String
            switch rawDefault.lowercased() {
            case "", "proxy": normDefault = WorkspaceDocument.canonicalProxyGroupId
            case "direct": normDefault = "direct"
            case "block": normDefault = "block"
            default: normDefault = rawDefault
            }
            schemes.append(WorkspaceRoutingScheme(
                id: schemeId,
                name: rp.name.isEmpty ? schemeId : rp.name,
                domainStrategy: rp.domainStrategy.isEmpty ? "as-is" : rp.domainStrategy,
                defaultTarget: normDefault,
                rules: schemeRules
            ))
        }
        if schemes.isEmpty { schemes = WorkspaceDocument.defaultRoutingSchemes() }
        let activeSchemeId = (!v1ActiveRpId.isEmpty && schemes.contains(where: { $0.id == v1ActiveRpId }))
            ? v1ActiveRpId
            : (schemes.first?.id ?? "rs_default")

        // 5. DNS (3 dead toggles already dropped by v2 struct) + legacy full_template -> raw_configs
        var migratedDns = v1.dns
        if migratedDns.simple.remoteDetourTarget.isEmpty {
            migratedDns.simple.remoteDetourTarget = WorkspaceDocument.canonicalProxyGroupId
        }
        if v1.fullTemplate.enabled && !v1.fullTemplate.templateKdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            rawConfigs.append(WorkspaceRawConfig(
                id: "raw_full_template",
                name: "Legacy Template",
                untrusted: false,
                overrideDns: false,
                kdl: v1.fullTemplate.templateKdl
            ))
        }

        // Preserve v1 revision untouched (NEVER bump workspace.revision during migration).
        let upgraded = WorkspaceDocument(
            schemaVersion: WorkspaceDocument.currentSchemaVersion,
            revision: v1.revision,
            updatedAtMs: v1.updatedAtMs,
            activeConfigMode: activeConfigMode,
            activeRoutingSchemeId: activeSchemeId,
            outbounds: outbounds,
            groups: groups,
            subscriptions: subscriptions,
            routingSchemes: schemes,
            dns: migratedDns,
            ruleSets: v1.ruleSetAssets,
            rawConfigs: rawConfigs
        )
        return WorkspaceV1UpgradeOutput(
            sourceSchemaVersion: 1,
            workspace: upgraded,
            hostAutoDetectInterface: hostAutoDetect,
            hostFindProcess: hostFindProcess,
            warnings: warnings
        )
    }

    /// Swift-side fallback JSON upgrader (used in SwiftPM tests when C `nexus_core_workspace_upgrade` is not linked).
    public static func upgradeJSON(_ rawJSON: String, activeProfileId: String = "") throws -> WorkspaceV1UpgradeOutput {
        guard let data = rawJSON.data(using: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        struct Probe: Decodable { let schemaVersion: Int?; enum CodingKeys: String, CodingKey { case schemaVersion = "schema_version" } }
        let ver = (try JSONDecoder().decode(Probe.self, from: data).schemaVersion) ?? 1
        if ver == 2 {
            let ws = try JSONDecoder().decode(WorkspaceDocument.self, from: data)
            return WorkspaceV1UpgradeOutput(
                sourceSchemaVersion: 2,
                workspace: ws,
                hostAutoDetectInterface: nil,
                hostFindProcess: nil,
                warnings: []
            )
        }
        guard ver == 1 else { throw WorkspaceSchemaError.unsupportedSchemaVersion(ver) }
        let v1 = try JSONDecoder().decode(LegacyV1WorkspaceDocument.self, from: data)
        return upgrade(v1: v1, activeProfileId: activeProfileId)
    }

    private static func isV1Xhttp(_ p: LegacyV1Profile) -> Bool {
        guard p.kind == "node", let n = p.node else { return false }
        let pr = n.protocolName.lowercased()
        let tr = n.transport.type.lowercased()
        return pr == "vless" && (tr == "xhttp" || tr == "splithttp")
    }

    private static func expandV1Chain(
        byId: [String: LegacyV1Profile],
        hopIds: [String],
        visiting: inout Set<String>,
        flatHops: inout [LegacyV1Profile]
    ) -> String? {
        if hopIds.isEmpty { return "proxy_chain has no hops" }
        for hid in hopIds {
            guard let hp = byId[hid] else { return "proxy_chain hop not found: \(hid)" }
            if visiting.contains(hid) { return "proxy_chain cycle detected at: \(hid)" }
            if hp.kind == "full_custom_kdl" { return "proxy_chain cannot include full_custom_kdl hop: \(hid)" }
            if isV1Xhttp(hp) { return "proxy_chain cannot include vless+xhttp hop: \(hid)" }
            if hp.kind == "policy_group" { return "proxy_chain hop '\(hid)' targets policy_group; v2 requires leaf outbound" }
            if hp.kind == "proxy_chain" {
                visiting.insert(hid)
                if let err = expandV1Chain(byId: byId, hopIds: hp.proxyChain?.hopIds ?? [], visiting: &visiting, flatHops: &flatHops) {
                    return err
                }
                visiting.remove(hid)
            } else if hp.kind == "node" || hp.kind == "custom_outbound" {
                flatHops.append(hp)
            } else {
                return "unsupported proxy_chain hop kind '\(hp.kind)' on \(hid)"
            }
        }
        return nil
    }
}
