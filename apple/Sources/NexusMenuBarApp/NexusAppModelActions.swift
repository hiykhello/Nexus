#if os(macOS) || os(iOS)
import Foundation
import Observation
import NexusCoreBridge

/// Control API, Keychain, Daemon, and runtime state actions for `NexusAppModel`.
extension NexusAppModel {
    func loadWorkspaceState(rootDirectory: URL? = nil) async {
        let baseDir = rootDirectory ?? resolvedPaths.dataDir
        let db = rootDirectory.map { NexusClientDatabase(rootDirectory: $0) } ?? clientDatabase

        let elevGen = elevationSaveGeneration
        if rootDirectory == nil, let pending = elevationSaveTask { await pending.value }
        let themeGen = themeSaveGeneration
        if rootDirectory == nil, let pendingTheme = themeSaveTask { await pendingTheme.value }

        let outcome = await ClientStorageGuard.loadOrBlock(
            rootDirectory: baseDir,
            database: db,
            defaultPlatform: resolvedPaths.platform
        )
        guard case .ready(let snapshot) = outcome else {
            if case .blocked(let message) = outcome {
                storageErrorMessage = message
                actionErrorMessage = message
            }
            refreshStorageBreakdown()
            return
        }

        storageErrorMessage = nil
        workspace = snapshot.workspace
        var loadedHost = snapshot.hostConfig
        loadedHost.applyResolvedPaths(resolvedPaths)
        hostConfig = loadedHost
        rebuildControlClient(fromListen: loadedHost.controlHttpListen)

        let savedMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        if (rootDirectory != nil || elevationSaveGeneration == elevGen), savedMode != _storedTunElevationMode {
            withMutation(keyPath: \.tunElevationMode) { _storedTunElevationMode = savedMode }
        }
        let savedTheme = await ThemePreferenceStore.load(from: db)
        if (rootDirectory != nil || themeSaveGeneration == themeGen), savedTheme != themePreset {
            themePreset = savedTheme
        }

        let tel = snapshot.telemetry
        if !tel.outboundMode.isEmpty, outboundModeTransition.pendingFrom == nil {
            outboundModeTransition.syncConfirmed(tel.outboundMode)
            outboundMode = outboundModeTransition.current
        }
        if tel.unreadUnexpectedCrash && !tel.lastCrashReason.isEmpty {
            actionErrorMessage = "上次异常退出：\(tel.lastCrashReason)"
        }
        refreshStorageBreakdown()
    }

    func setThemePreset(_ preset: NexusThemePreset) {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        guard preset != themePreset else { return }
        themeSaveGeneration &+= 1
        themePreset = preset
        let db = clientDatabase
        let previous = themeSaveTask
        themeSaveTask = Task {
            _ = await previous?.value
            try? await ThemePreferenceStore.save(preset, to: db)
        }
    }

    func queryDnsForPalette(domain: String) async -> Result<DnsQueryResponse, Error> {
        do {
            return .success(try await httpControl.queryDns(name: domain, type: "A", server: nil))
        } catch {
            return .failure(error)
        }
    }

    func saveHostConfig() async {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        var next = hostConfig
        next.applyResolvedPaths(resolvedPaths)
        let store = HostConfigStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            let saved = try await store.save(next)
            hostConfig = saved
            rebuildControlClient(fromListen: saved.controlHttpListen)
            actionErrorMessage = nil
            statusSummary = "设置已保存"
        } catch {
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func saveBearerToken(_ rawToken: String) {
        let trimmed = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if keychainStore.saveToken(trimmed) {
            hasStoredBearerToken = true
            rebuildControlClient(fromListen: hostConfig.controlHttpListen)
            actionErrorMessage = nil
            statusSummary = "密钥已保存"
        } else {
            actionErrorMessage = "保存密钥失败"
        }
    }

    func clearBearerToken() {
        keychainStore.deleteToken()
        hasStoredBearerToken = false
        rebuildControlClient(fromListen: hostConfig.controlHttpListen)
        actionErrorMessage = nil
        statusSummary = "密钥已清除"
    }

    func rebuildControlClient(fromListen listen: String) {
        let trimmed = listen.trimmingCharacters(in: .whitespacesAndNewlines)
        let urlString = trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")
            ? trimmed
            : "http://\(trimmed.isEmpty ? "127.0.0.1:9090" : trimmed)"
        guard let url = URL(string: urlString) else { return }
        controlEndpoint = url.absoluteString
        let token = keychainStore.loadToken()
        guard url != activeControlURL || token != activeControlToken else { return }
        activeControlURL = url
        activeControlToken = token
        let wasRunning = isRunning
        stopLiveStreams()
        httpControl = HttpControlClient(baseURL: url, bearerToken: token)
        if wasRunning { startLiveStreams() }
    }

    func refreshStatus() async {
        daemonState = daemonController.status()
        loginItemStatus = LoginItemManager.currentStatus()
        await loadWorkspaceState()
        if let snap = try? await httpControl.statusSnapshot() {
            applyStatusSnapshot(snap)
            if !isStorageBlocked { actionErrorMessage = nil }
            let modeGen = outboundModeTransition.generation
            if let modeSnap = try? await httpControl.fetchMode(), modeGen == outboundModeTransition.generation {
                outboundModeTransition.syncConfirmed(modeSnap.mode)
                outboundMode = outboundModeTransition.current
            }
            startLiveStreams()
            return
        }
        do {
            let text = try await session.status()
            isRunning = true
            if !isStorageBlocked { actionErrorMessage = nil }
            statusSummary = NexusDisplayCopy.coreStateTitle(text.trimmingCharacters(in: .whitespacesAndNewlines))
        } catch {
            isRunning = false
            pendingReloadRestartRequired = false
            pendingReloadRestartReasons = []
            stopLiveStreams()
            statusSummary = "未连接"
            if !isStorageBlocked { actionErrorMessage = NexusDisplayCopy.friendlyErrorMessage(error) }
        }
    }

    func setOutboundMode(_ mode: String) async {
        let (_, gen) = outboundModeTransition.begin(to: mode)
        outboundMode = outboundModeTransition.current
        let telStore = TelemetryStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            let updated = try await httpControl.setMode(mode)
            guard outboundModeTransition.commit(updated.mode, for: gen) else { return }
            outboundMode = outboundModeTransition.current
            if !isStorageBlocked { _ = try? await telStore.setOutboundMode(updated.mode) }
            if !isStorageBlocked { actionErrorMessage = nil }
            let title = NexusDisplayCopy.outboundModeTitle(updated.mode)
            recordSparklineOnset(title)
            statusSummary = "\(title)模式"
        } catch {
            guard let reverted = outboundModeTransition.rollback(for: gen) else { return }
            outboundMode = reverted
            if !isStorageBlocked { _ = try? await telStore.setOutboundMode(reverted) }
            actionErrorMessage = "切换失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func reloadConfig() async {
        do {
            let result = try await httpControl.reloadDetailed()
            actionErrorMessage = nil
            applyReloadResult(result)
        } catch {
            do {
                let raw = try await session.reload()
                actionErrorMessage = nil
                applyReloadResult(ReloadOperationResult.parseWire(raw))
            } catch {
                actionErrorMessage = "重载失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
    }

    func applyLogLevel(_ level: String, domain: String = "global") async {
        let previous = logLevel
        logLevelGeneration &+= 1
        let gen = logLevelGeneration
        logLevel = level
        do {
            try await httpControl.setLogLevel(domain: domain, level: level)
            guard gen == logLevelGeneration else { return }
            actionErrorMessage = nil
        } catch {
            do {
                _ = try await session.setLogLevel(level)
                guard gen == logLevelGeneration else { return }
                actionErrorMessage = nil
            } catch {
                guard gen == logLevelGeneration else { return }
                logLevel = previous
                actionErrorMessage = "日志级别失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
        guard gen == logLevelGeneration else { return }
        await refreshLogs()
    }

    func refreshLogs() async {
        if let snap = try? await httpControl.logs(level: "trace", domain: logDomainFilter, search: logSearch, limit: 200) {
            logs = snap.entries
        }
    }

    func clearLogs() { logs = [] }

    func inspectConnection(id: String) async {
        if let detail = try? await httpControl.connectionDetail(id: id) {
            selectedConnectionDetail = detail
        } else if let cached = connections.first(where: { $0.id == id }) {
            selectedConnectionDetail = cached
        }
    }

    func refreshGroupsAndMetrics() async {
        if let fetched = try? await httpControl.groups() { groups = fetched }
        if let conns = try? await httpControl.connections() { connections = conns }
        if let snap = try? await httpControl.metrics() {
            metrics = snap
            recordThroughputSample(up: snap.uploadBytes, down: snap.downloadBytes)
        }
        if let diag = try? await httpControl.diagnostics() { diagnostics = diag }
        residentMemoryMiB = TunnelMemoryMonitor.currentResidentMemoryMiB()
    }

    func selectMember(group: String, member: String) async {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        let gen = groupSelectionGenerations[group, default: 0] &+ 1
        groupSelectionGenerations[group] = gen
        let previousTask = groupSelectionTasks[group]
        let task = Task {
            _ = await previousTask?.value
            guard gen == groupSelectionGenerations[group] else { return }

            // Gate UI update and Core hot-switch on confirmed SQLite persistence first.
            let persisted = await persistGroupSelectedTarget(groupTag: group, memberTag: member)
            guard persisted, gen == groupSelectionGenerations[group] else { return }

            let previousGroup = groups.first(where: { $0.tag == group })
            var onsetTitle = workspace.targetDisplayName(for: member)
            if let idx = groups.firstIndex(where: { $0.tag == group }) {
                let current = groups[idx]
                let memberDisplay = current.members.first(where: { $0.name == member })?.displayTitle
                if let memberDisplay, !memberDisplay.isEmpty { onsetTitle = memberDisplay }
                groups[idx] = OutboundGroupSnapshot(
                    tag: current.tag,
                    displayName: current.displayName,
                    mode: current.mode,
                    active: member,
                    selectedDisplayName: memberDisplay,
                    manualOverride: true,
                    members: current.members
                )
            }

            guard isRunning else {
                actionErrorMessage = nil
                recordSparklineOnset(onsetTitle)
                return
            }

            do {
                try await httpControl.selectGroup(tag: group, member: member)
                guard gen == groupSelectionGenerations[group] else { return }
                actionErrorMessage = nil
                recordSparklineOnset(onsetTitle)
            } catch {
                do {
                    _ = try await session.selectOutbound(group: group, member: member)
                    guard gen == groupSelectionGenerations[group] else { return }
                    actionErrorMessage = nil
                    recordSparklineOnset(onsetTitle)
                } catch {
                    guard gen == groupSelectionGenerations[group] else { return }
                    if let previousGroup, let idx = groups.firstIndex(where: { $0.tag == group }) {
                        groups[idx] = previousGroup
                    }
                    actionErrorMessage = "切换失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                }
            }
            guard gen == groupSelectionGenerations[group] else { return }
            await refreshGroupsAndMetrics()
        }
        groupSelectionTasks[group] = task
        await task.value
        if groupSelectionGenerations[group] == gen {
            groupSelectionTasks[group] = nil
        }
    }

    func mirrorExternalSelectorChange(groupTag: String, memberTag: String) {
        if let idx = groups.firstIndex(where: { $0.tag == groupTag }) {
            let current = groups[idx]
            let memberDisplay = current.members.first(where: { $0.name == memberTag })?.displayTitle
            groups[idx] = OutboundGroupSnapshot(
                tag: current.tag,
                displayName: current.displayName,
                mode: current.mode,
                active: memberTag,
                selectedDisplayName: memberDisplay,
                manualOverride: true,
                members: current.members
            )
        }
        Task { await persistGroupSelectedTarget(groupTag: groupTag, memberTag: memberTag, reportMissingGroupError: false) }
    }

    func resetGroupAuto(group: String) async {
        do {
            try await httpControl.resetGroupAuto(tag: group)
            actionErrorMessage = nil
            recordSparklineOnset("自动")
        } catch {
            do {
                _ = try await session.resetGroupAuto(group: group)
                actionErrorMessage = nil
                recordSparklineOnset("自动")
            } catch {
                actionErrorMessage = "恢复自动失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
        await refreshGroupsAndMetrics()
    }

    func probeGroup(group: String) async {
        let title = groups.first(where: { $0.tag == group })?.displayTitle ?? workspace.targetDisplayName(for: group)
        do {
            try await httpControl.probeGroup(tag: group)
            actionErrorMessage = nil
            lastProbeBanner = "已测速 · \(title)"
        } catch {
            lastProbeBanner = "测速失败 · \(title)"
        }
        await refreshGroupsAndMetrics()
    }

    func probeOutbound(tag: String) async {
        let title = workspace.targetDisplayName(for: tag)
        probingOutbounds.insert(tag)
        defer { probingOutbounds.remove(tag) }
        do {
            let res = try await httpControl.probeOutbound(tag: tag)
            let stateText = NexusDisplayCopy.coreStateTitle(res.state)
            lastProbeBanner = res.latencyMs.map { "\(title) · \(stateText) · \($0) ms" } ?? "\(title) · \(stateText)"
        } catch {
            lastProbeBanner = "\(title) · 测速失败"
        }
        await refreshGroupsAndMetrics()
    }

    func refreshRules() async {
        if let fetched = try? await httpControl.fetchRules() { rules = fetched }
    }

    func runDnsQuery(name: String, type: String, server: String?) async {
        isQueryingDns = true
        dnsError = nil
        defer { isQueryingDns = false }
        do {
            dnsResponse = try await httpControl.queryDns(name: name, type: type, server: server)
        } catch {
            dnsError = NexusDisplayCopy.friendlyErrorMessage(error)
        }
    }

    func flushFakeIpCache() async {
        do {
            let res = try await httpControl.flushFakeIpCache()
            cacheActionMessage = "FakeIP 已刷新 (\(res.flushed))"
            actionErrorMessage = nil
        } catch {
            let msg = "FakeIP 刷新失败"
            cacheActionMessage = msg
            actionErrorMessage = msg
        }
    }

    func clearCache(scope: String = "all") async {
        let label = scope == "dns" ? "DNS 缓存" : "缓存"
        do {
            try await httpControl.clearCache(scope: scope)
            cacheActionMessage = "\(label)已清空"
            actionErrorMessage = nil
        } catch {
            let msg = "清空\(label)失败"
            cacheActionMessage = msg
            actionErrorMessage = msg
        }
    }

    func closeConnection(id: String) async {
        do {
            try await httpControl.closeConnection(id: id)
            if selectedConnectionDetail?.id == id { selectedConnectionDetail = nil }
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "断开失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
        await refreshGroupsAndMetrics()
    }

    func closeAllConnections() async {
        do {
            try await httpControl.closeAllConnections()
            selectedConnectionDetail = nil
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "断开全部失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
        await refreshGroupsAndMetrics()
    }

    func registerDaemon() {
        do {
            try daemonController.register()
            daemonState = daemonController.status()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "启用后台服务失败"
        }
    }

    func unregisterDaemon() async {
        do {
            try await daemonController.unregister()
            daemonState = daemonController.status()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "停用后台服务失败"
        }
    }

    func registerLoginItem() {
        do {
            try LoginItemManager.register()
            loginItemStatus = LoginItemManager.currentStatus()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "启用自启失败"
        }
    }

    func unregisterLoginItem() async {
        do {
            try await LoginItemManager.unregister()
            loginItemStatus = LoginItemManager.currentStatus()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "取消自启失败"
        }
    }
}
#endif
