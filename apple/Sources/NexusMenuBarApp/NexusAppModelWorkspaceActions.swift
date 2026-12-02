#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Workspace v2 entity CRUD, Routing Schemes, Raw Config (Settings -> Advanced only),
/// and standardized macOS/iOS Storage & Path management actions for `NexusAppModel`.
extension NexusAppModel {
    private func ensureStorageWritable() -> Bool {
        if let err = storageErrorMessage {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(err)
            return false
        }
        return true
    }

    @discardableResult
    private func saveWorkspaceDocument(_ next: WorkspaceDocument, successStatus: String? = nil) async -> Bool {
        guard ensureStorageWritable() else { return false }
        let store = WorkspaceStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            workspace = try await store.save(next)
            actionErrorMessage = nil
            if let successStatus { statusSummary = successStatus }
            refreshStorageBreakdown()
            return true
        } catch {
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return false
        }
    }

    @discardableResult
    func persistGroupSelectedTarget(
        groupTag: String,
        memberTag: String,
        expectedConfigMode: String? = nil,
        expectedGroupID: String? = nil,
        selectionKey: String? = nil,
        expectedGeneration: UInt64? = nil,
        reportMissingGroupError: Bool = true
    ) async -> Bool {
        func isCurrent() -> Bool {
            guard !Task.isCancelled else { return false }
            if let expectedConfigMode, currentActiveConfigMode != expectedConfigMode { return false }
            if let selectionKey, let expectedGeneration, groupSelectionGenerations[selectionKey] != expectedGeneration {
                return false
            }
            return true
        }
        guard isCurrent(), ensureStorageWritable() else { return false }
        let store = WorkspaceStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)

        // Resolve the active config BEFORE resolving group tags so raw KDL tags (e.g. "proxy")
        // never overwrite a managed workspace group row.
        if let rawConfig = workspace.activeRawConfig {
            let rawConfigID = rawConfig.id
            do {
                let updated = try await store.updateRawConfigGroupSelection(
                    rawConfigId: rawConfigID,
                    groupTag: groupTag,
                    memberTag: memberTag
                )
                guard isCurrent(), workspace.activeRawConfig?.id == rawConfigID else { return false }
                guard updated else {
                    if reportMissingGroupError { actionErrorMessage = "保存失败：未找到原始配置 \(rawConfigID)" }
                    return false
                }
                return true
            } catch {
                guard isCurrent() else { return false }
                actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                return false
            }
        }

        let targetIdx: Int? = if let expectedGroupID {
            workspace.groups.firstIndex(where: { $0.id == expectedGroupID })
        } else {
            workspace.groups.firstIndex(where: { $0.tag == groupTag || $0.id == groupTag })
        }
        guard let idx = targetIdx else {
            if reportMissingGroupError, isCurrent() { actionErrorMessage = "保存失败：未找到代理组 \(groupTag)" }
            return false
        }
        let resolvedTargetId: String
        if let ob = workspace.outbounds.first(where: { $0.tag == memberTag || $0.id == memberTag }) {
            resolvedTargetId = ob.id
        } else if let grp = workspace.groups.first(where: { $0.tag == memberTag || $0.id == memberTag }) {
            resolvedTargetId = grp.id
        } else {
            resolvedTargetId = memberTag
        }
        let groupID = workspace.groups[idx].id
        do {
            let updated = try await store.updateGroupSelectedTarget(groupIdOrTag: groupID, selectedTarget: resolvedTargetId)
            guard isCurrent() else { return false }
            guard updated, let currentIdx = workspace.groups.firstIndex(where: { $0.id == groupID }) else {
                if reportMissingGroupError { actionErrorMessage = "保存失败：未找到代理组 \(groupTag)" }
                return false
            }
            workspace.groups[currentIdx].selectedTarget = resolvedTargetId
            return true
        } catch {
            guard isCurrent() else { return false }
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return false
        }
    }

    // MARK: - Outbounds, Groups & Subscriptions

    func importShareLink(_ rawURI: String) async {
        guard ensureStorageWritable() else { return }
        do {
            let parsed = try ShareLinkParser.parse(rawURI)
            let newID = WorkspaceStore.newOutboundID()
            let name = parsed.tag.isEmpty ? "\(parsed.host):\(parsed.port)" : parsed.tag
            let item = WorkspaceOutbound(
                id: newID,
                name: name,
                kind: .protocol,
                node: WorkspaceNodeConfig(
                    protocolName: parsed.scheme.rawValue,
                    server: parsed.host,
                    port: Int(parsed.port),
                    username: parsed.username,
                    password: parsed.secret,
                    method: parsed.method,
                    flow: parsed.flow,
                    tls: WorkspaceTlsConfig(
                        enabled: !parsed.sni.isEmpty || !parsed.realityPublicKey.isEmpty,
                        sni: parsed.sni,
                        fingerprint: parsed.fingerprint,
                        realityPublicKey: parsed.realityPublicKey,
                        realityShortId: parsed.realityShortId
                    ),
                    transport: WorkspaceTransportConfig(
                        type: parsed.transport,
                        host: parsed.transport == "grpc" ? "" : parsed.hostHeader,
                        path: parsed.transport == "grpc" ? "" : parsed.path,
                        serviceName: parsed.transport == "grpc" ? parsed.path : "",
                        authority: parsed.transport == "grpc" ? parsed.hostHeader : ""
                    )
                ),
                sortOrder: workspace.outbounds.count
            )
            var next = workspace
            next.outbounds.append(item)
            if let proxyIdx = next.groups.firstIndex(where: { $0.id == WorkspaceDocument.canonicalProxyGroupId }),
               next.groups[proxyIdx].selectedTarget.isEmpty {
                next.groups[proxyIdx].selectedTarget = item.id
            }
            await saveWorkspaceDocument(next, successStatus: "已导入 \(item.displayName)")
        } catch {
            actionErrorMessage = "链接无效：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func deleteOutbound(_ id: String) async {
        var next = workspace
        next.outbounds.removeAll { $0.id == id }
        for idx in next.outbounds.indices where next.outbounds[idx].detourTarget == id {
            next.outbounds[idx].detourBroken = true
        }
        for idx in next.groups.indices {
            next.groups[idx].staticMembers.removeAll { $0 == id }
            if next.groups[idx].selectedTarget == id {
                next.groups[idx].selectedTarget = next.outbounds.first?.id ?? ""
            }
        }
        await saveWorkspaceDocument(next, successStatus: "节点已删除")
    }

    func togglePinOutbound(_ id: String) async {
        var next = workspace
        guard let idx = next.outbounds.firstIndex(where: { $0.id == id }) else { return }
        next.outbounds[idx].pinned.toggle()
        await saveWorkspaceDocument(next)
    }

    func setOutboundDetour(outboundId: String, targetId: String) async {
        if !targetId.isEmpty && workspace.wouldCreateDetourCycle(outboundId: outboundId, targetId: targetId) {
            actionErrorMessage = "前置形成环路"
            return
        }
        var next = workspace
        guard let idx = next.outbounds.firstIndex(where: { $0.id == outboundId }) else { return }
        next.outbounds[idx].detourTarget = targetId
        next.outbounds[idx].detourBroken = false
        await saveWorkspaceDocument(next, successStatus: "前置已更新")
    }

    func createGroup(_ group: WorkspaceGroup) async {
        var next = workspace
        next.groups.append(group)
        await saveWorkspaceDocument(next, successStatus: "已新建 \(group.displayName)")
    }

    func addSubscription(name: String, url: String, kind: WorkspaceSubscriptionKind) async {
        let safeURL = SubscriptionInfoParser.sanitizeSafeURL(url)
        guard !safeURL.isEmpty else {
            actionErrorMessage = "订阅链接无效"
            return
        }
        var next = workspace
        let sub = WorkspaceSubscriptionItem(
            id: WorkspaceStore.newSubscriptionID(),
            name: name,
            kind: kind,
            url: safeURL,
            updatedAtMs: Int64(Date().timeIntervalSince1970 * 1000)
        )
        next.subscriptions.append(sub)
        await saveWorkspaceDocument(next, successStatus: "已添加订阅")
    }

    func refreshSubscription(_ id: String) async {
        guard let idx = workspace.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        var next = workspace
        next.subscriptions[idx].updatedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
        await saveWorkspaceDocument(next, successStatus: "订阅已更新")
    }

    func deleteSubscription(_ id: String) async {
        var next = workspace
        next.subscriptions.removeAll { $0.id == id }
        next.outbounds.removeAll { $0.subscriptionId == id }
        await saveWorkspaceDocument(next, successStatus: "订阅已删除")
    }

    // MARK: - Routing Schemes & Simple DNS

    func selectRoutingScheme(_ id: String) async {
        guard ensureStorageWritable() else { return }
        guard workspace.routingSchemes.contains(where: { $0.id == id }) else { return }
        var next = workspace
        next.activeRoutingSchemeId = id
        guard await saveWorkspaceDocument(next) else { return }
        if outboundMode != "rule" {
            await setOutboundMode("rule")
        }
        if isRunning {
            await reloadConfig()
        }
        recordSparklineOnset(workspace.activeRoutingScheme().name)
    }

    func createRoutingScheme(name: String) async {
        var next = workspace
        let scheme = WorkspaceRoutingScheme(
            id: WorkspaceStore.newRoutingSchemeID(),
            name: name,
            domainStrategy: "as-is",
            defaultTarget: WorkspaceDocument.canonicalProxyGroupId,
            rules: WorkspaceDocument.defaultRoutingSchemes()[0].rules
        )
        next.routingSchemes.append(scheme)
        next.activeRoutingSchemeId = scheme.id
        await saveWorkspaceDocument(next, successStatus: "已新建方案")
    }

    func duplicateRoutingScheme(_ id: String) async {
        guard let source = workspace.routingSchemes.first(where: { $0.id == id }) else { return }
        var copy = source
        copy.id = WorkspaceStore.newRoutingSchemeID()
        copy.name = "\(source.name) 副本"
        var next = workspace
        next.routingSchemes.append(copy)
        next.activeRoutingSchemeId = copy.id
        await saveWorkspaceDocument(next, successStatus: "已复制方案")
    }

    func deleteRoutingScheme(_ id: String) async {
        guard workspace.routingSchemes.count > 1 else { return }
        var next = workspace
        next.routingSchemes.removeAll { $0.id == id }
        if next.activeRoutingSchemeId == id {
            next.activeRoutingSchemeId = next.routingSchemes.first?.id ?? "rs_default"
        }
        await saveWorkspaceDocument(next, successStatus: "方案已删除")
    }

    func updateRoutingScheme(_ scheme: WorkspaceRoutingScheme) async {
        var next = workspace
        guard let idx = next.routingSchemes.firstIndex(where: { $0.id == scheme.id }) else { return }
        next.routingSchemes[idx] = scheme
        await saveWorkspaceDocument(next, successStatus: "方案已保存")
    }

    func updateSimpleDns(_ simple: WorkspaceSimpleDnsConfig) async {
        var next = workspace
        next.dns.mode = "simple"
        next.dns.simple = simple
        await saveWorkspaceDocument(next, successStatus: "DNS 已保存")
    }

    // MARK: - Raw Config (Settings -> Advanced ONLY)

    func addRawConfig(name: String, kdl: String, overrideDns: Bool) async {
        var next = workspace
        let item = WorkspaceRawConfig(
            id: WorkspaceStore.newRawConfigID(),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            untrusted: false,
            overrideDns: overrideDns,
            kdl: kdl
        )
        next.rawConfigs.append(item)
        await saveWorkspaceDocument(next, successStatus: "原始配置已保存")
    }

    func activateRawConfig(_ id: String) async {
        guard ensureStorageWritable() else { return }
        guard workspace.rawConfigs.contains(where: { $0.id == id }) else { return }
        var next = workspace
        next.activeConfigMode = "raw_config:\(id)"
        guard await saveWorkspaceDocument(next, successStatus: "已启用原始配置") else { return }
        lastRestoredRawConfigId = nil
        if isRunning {
            await reloadConfig()
            await restoreActiveRawConfigSelectionsIfNeeded(force: true)
        }
    }

    func exitRawConfigMode() async {
        guard ensureStorageWritable() else { return }
        var next = workspace
        next.activeConfigMode = "workspace"
        guard await saveWorkspaceDocument(next, successStatus: "已恢复标准模式") else { return }
        lastRestoredRawConfigId = nil
        if isRunning { await reloadConfig() }
    }

    func deleteRawConfig(_ id: String) async {
        var next = workspace
        next.rawConfigs.removeAll { $0.id == id }
        if next.activeConfigMode == "raw_config:\(id)" {
            next.activeConfigMode = "workspace"
            lastRestoredRawConfigId = nil
        }
        if await saveWorkspaceDocument(next, successStatus: "原始配置已删除") {
            try? await clientDatabase.deleteHostKV(WorkspaceStore.rawConfigSelectionsKey(for: id))
        }
    }

    // MARK: - Storage & Standardized Paths

    func refreshStorageBreakdown() {
        storageBreakdown = AppleStoragePaths.computeStorageBreakdown(paths: resolvedPaths)
    }

    func compactDatabase() async {
        guard ensureStorageWritable() else { return }
        do {
            try await clientDatabase.shrinkMemory()
            residentMemoryMiB = TunnelMemoryMonitor.currentResidentMemoryMiB()
            refreshStorageBreakdown()
            actionErrorMessage = nil
            statusSummary = "内存已回收"
        } catch {
            actionErrorMessage = "回收失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func clearLocalCache() async {
        do {
            _ = try AppleStoragePaths.clearCacheDirectory(paths: resolvedPaths)
            refreshStorageBreakdown()
            actionErrorMessage = nil
            statusSummary = "本地缓存已清理"
        } catch {
            actionErrorMessage = "清理失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func applyPathOverrides(_ overrides: ApplePathOverrides) async {
        do {
            let defaults = AppleStoragePaths.resolve(
                platform: resolvedPaths.platform,
                overrides: ApplePathOverrides(),
                isSandboxed: resolvedPaths.isSandboxed
            )
            try AppleStoragePaths.validateOverrides(
                overrides,
                platform: resolvedPaths.platform,
                isSandboxed: resolvedPaths.isSandboxed,
                defaultPaths: defaults
            )
            let nextPaths = AppleStoragePaths.resolve(
                platform: resolvedPaths.platform,
                overrides: overrides,
                isSandboxed: resolvedPaths.isSandboxed
            )
            try await clientDatabase.checkpointAndClose()
            try AppleStoragePaths.saveOverrides(
                overrides,
                to: bootstrapConfigDir,
                platform: resolvedPaths.platform,
                isSandboxed: resolvedPaths.isSandboxed,
                defaultPaths: defaults
            )
            pathOverrides = overrides
            resolvedPaths = nextPaths
            clientDatabase = NexusClientDatabase(dbURL: nextPaths.databaseURL)
            session = ControlSocketSession(socketPath: nextPaths.controlSocketPath)
            var nextHost = hostConfig
            nextHost.applyResolvedPaths(nextPaths)
            hostConfig = nextHost
            await loadWorkspaceState()
            if !isStorageBlocked {
                actionErrorMessage = nil
                statusSummary = "路径已更新"
            }
        } catch {
            actionErrorMessage = NexusDisplayCopy.friendlyErrorMessage(error)
        }
    }

    func resetPathOverridesToDefault() async {
        await applyPathOverrides(ApplePathOverrides())
    }

    func exportWorkspaceBackupJSON() -> String? {
        guard !isStorageBlocked else { return nil }
        return try? workspace.encodeCanonicalJSON(pretty: true)
    }

    func importWorkspaceBackupJSON(_ rawJSON: String) async {
        guard ensureStorageWritable() else { return }
        do {
            let decoded = try WorkspaceDocument.decodeCanonicalJSON(rawJSON)
            await saveWorkspaceDocument(decoded, successStatus: "备份已导入")
        } catch {
            actionErrorMessage = "导入备份失败"
        }
    }
}
#endif
