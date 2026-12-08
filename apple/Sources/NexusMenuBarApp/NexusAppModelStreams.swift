#if os(macOS) || os(iOS)
import Foundation
#if canImport(Darwin)
import Darwin
#endif
import NexusCoreBridge

/// Live WebSocket/SSE stream lifecycle and 1Hz counter/structural snapshot updates for `NexusAppModel`.
extension NexusAppModel {
    func startLiveStreams() {
        if wsStreamTask != nil { return }
        if statusStreamTask != nil || connectionsStreamTask != nil || logStreamTask != nil {
            if !isLogPaused && logStreamTask == nil { startSseLogStream() }
            return
        }
        let client = httpControl
        let sinceSeq = logs.last?.seq ?? 0
        let generation = liveStreamGeneration
        wsStreamTask = Task { [weak self] in
            var shouldFallbackToSse = false
            do {
                for try await event in client.streamControlWebSocket(
                    channels: ControlWsChannel.allCases,
                    since: sinceSeq,
                    intervalMs: 1000
                ) {
                    guard let self, !Task.isCancelled, self.liveStreamGeneration == generation else { break }
                    self.handleControlWsEvent(event)
                }
            } catch {
                if !Task.isCancelled { shouldFallbackToSse = true }
            }
            guard let self, self.liveStreamGeneration == generation else { return }
            self.wsStreamTask = nil
            self.isWebSocketActive = false
            if self.logStreamTask == nil { self.isLogStreaming = false }
            if shouldFallbackToSse && !Task.isCancelled && self.isRunning {
                self.startSseFallbackStreams()
            }
        }
    }

    func handleControlWsEvent(_ event: ControlWsEvent) {
        switch event {
        case .connected:
            isWebSocketActive = true
            isLogStreaming = !isLogPaused
        case .authOk, .subscribed, .pong:
            break
        case .log(let entry):
            if !isLogPaused { appendLogEntry(entry) }
        case .connections(let snap):
            connections = snap.connections
        case .metrics(let snap):
            applyStatusSnapshot(snap)
        case .selectorChanged(let groupTag, let memberTag):
            mirrorExternalSelectorChange(groupTag: groupTag, memberTag: memberTag)
        case .serverError(_, let message):
            if !message.isEmpty { actionErrorMessage = "连接中断" }
        }
    }

    func startSseFallbackStreams() {
        let client = httpControl
        let generation = liveStreamGeneration
        if statusStreamTask == nil {
            statusStreamTask = Task { [weak self] in
                do {
                    for try await snap in client.streamStatus(intervalMs: 1000) {
                        guard let self, !Task.isCancelled, self.liveStreamGeneration == generation else { break }
                        self.applyStatusSnapshot(snap)
                    }
                } catch {}
                guard let self, self.liveStreamGeneration == generation else { return }
                self.statusStreamTask = nil
            }
        }
        if connectionsStreamTask == nil {
            connectionsStreamTask = Task { [weak self] in
                do {
                    for try await conns in client.streamConnections(intervalMs: 1000) {
                        guard let self, !Task.isCancelled, self.liveStreamGeneration == generation else { break }
                        self.connections = conns
                    }
                } catch {}
                guard let self, self.liveStreamGeneration == generation else { return }
                self.connectionsStreamTask = nil
            }
        }
        if !isLogPaused && logStreamTask == nil {
            startSseLogStream()
        }
    }

    private func startSseLogStream() {
        let client = httpControl
        let sinceSeq = logs.last?.seq ?? 0
        let generation = liveStreamGeneration
        isLogStreaming = true
        logStreamTask = Task { [weak self] in
            do {
                for try await entry in client.streamLogs(level: "trace", since: sinceSeq) {
                    guard let self, !Task.isCancelled, self.liveStreamGeneration == generation else { break }
                    if !self.isLogPaused { self.appendLogEntry(entry) }
                }
            } catch {}
            guard let self, self.liveStreamGeneration == generation else { return }
            self.isLogStreaming = false
            self.logStreamTask = nil
        }
    }

    func stopLiveStreams() {
        liveStreamGeneration &+= 1
        wsStreamTask?.cancel()
        wsStreamTask = nil
        statusStreamTask?.cancel()
        statusStreamTask = nil
        connectionsStreamTask?.cancel()
        connectionsStreamTask = nil
        logStreamTask?.cancel()
        logStreamTask = nil
        isWebSocketActive = false
        isLogStreaming = false
    }

    func toggleLogPause() {
        isLogPaused.toggle()
        if isWebSocketActive {
            isLogStreaming = !isLogPaused
            return
        }
        if isLogPaused {
            logStreamTask?.cancel()
            logStreamTask = nil
            isLogStreaming = false
        } else if isRunning {
            startLiveStreams()
        }
    }

    /// Updates 1Hz counters while mutating structural status fields strictly on `!=`
    /// so steady-state ticks never cascade invalidation into root/header views.
    func applyStatusSnapshot(_ snap: StatusSnapshot) {
        statusSnapshot = snap
        let nextRunning = snap.state.lowercased() == "running"
        if isRunning != nextRunning { isRunning = nextRunning }
        if nextRunning {
            let since = connectedSince ?? Date()
            if connectedSince == nil { connectedSince = since }
            let elapsed = UInt64(max(0, Int(Date().timeIntervalSince(since))))
            if uptimeSeconds != elapsed { uptimeSeconds = elapsed }
        } else {
            if connectedSince != nil { connectedSince = nil }
            if uptimeSeconds != 0 { uptimeSeconds = 0 }
        }
        if runtimeComponents != snap.components { runtimeComponents = snap.components }
        if statusRestartRequired != snap.restartRequired { statusRestartRequired = snap.restartRequired }
        if statusRestartReasons != snap.restartReasons { statusRestartReasons = snap.restartReasons }
        if statusWorkers != snap.workers { statusWorkers = snap.workers }
        if statusListeners != snap.listeners { statusListeners = snap.listeners }
        if !nextRunning {
            cancelPendingSelectionAndReplayTasks()
            if pendingReloadRestartRequired { pendingReloadRestartRequired = false }
            if !pendingReloadRestartReasons.isEmpty { pendingReloadRestartReasons = [] }
        }
        let nextSummary = snap.hasDegradedComponents ? "部分异常" : NexusDisplayCopy.coreStateTitle(snap.state)
        if statusSummary != nextSummary { statusSummary = nextSummary }
        metrics = MetricsSnapshot(
            controlGeneration: snap.controlGeneration,
            activeSessions: snap.activeSessions,
            uploadBytes: snap.uploadBytesTotal,
            downloadBytes: snap.downloadBytesTotal
        )
        recordThroughputSample(up: snap.uploadBytesTotal, down: snap.downloadBytesTotal)
        let nextMem = TunnelMemoryMonitor.currentResidentMemoryMiB()
        if abs(residentMemoryMiB - nextMem) >= 0.05 {
            residentMemoryMiB = nextMem
        }
    }

    func recordThroughputSample(up: UInt64, down: UInt64) {
        let now = Date()
        if let prev = lastSampleAt {
            let dt = max(0.2, now.timeIntervalSince(prev))
            let dUp = up >= lastSampleUp ? Double(up - lastSampleUp) / dt : 0
            let dDown = down >= lastSampleDown ? Double(down - lastSampleDown) / dt : 0
            txRateBytesPerSec = dUp
            rxRateBytesPerSec = dDown
            txHistory.append(dUp)
            rxHistory.append(dDown)
            if txHistory.count > 60 { txHistory.removeFirst(txHistory.count - 60) }
            if rxHistory.count > 60 { rxHistory.removeFirst(rxHistory.count - 60) }
        }
        lastSampleUp = up
        lastSampleDown = down
        lastSampleAt = now
    }

    func appendLogEntry(_ entry: LogRingEntry) {
        if logs.last?.seq == entry.seq { return }
        logs.append(entry)
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }

    func handleScenePhaseChange(isActive: Bool) {
        if isActive {
            if isRunning { startLiveStreams() }
            return
        }
        stopLiveStreams()
        lastSampleAt = nil
        let db = clientDatabase
        Task {
            try? await db.shrinkMemory()
            #if canImport(Darwin)
            malloc_zone_pressure_relief(nil, 0)
            #endif
        }
    }
}
#endif
