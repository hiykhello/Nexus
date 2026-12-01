#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Runtime component health and reload-restart state helpers for `NexusAppModel`.
extension NexusAppModel {
    var effectiveRestartRequired: Bool {
        isRunning && (statusSnapshot.restartRequired || pendingReloadRestartRequired)
    }

    var effectiveRestartReasons: [String] {
        guard isRunning else { return [] }
        var seen: Set<String> = []
        var merged: [String] = []
        for reason in statusSnapshot.restartReasons + pendingReloadRestartReasons where !reason.isEmpty {
            if seen.insert(reason).inserted { merged.append(reason) }
        }
        return merged
    }

    var runtimeComponents: RuntimeComponentsSnapshot {
        statusSnapshot.components
    }

    func applyReloadResult(_ result: ReloadOperationResult) {
        if result.restartRequired {
            pendingReloadRestartRequired = true
            pendingReloadRestartReasons = result.restartReasons
            statusSummary = NexusDisplayCopy.restartRequiredSummary(reasons: result.restartReasons)
        } else {
            pendingReloadRestartRequired = false
            pendingReloadRestartReasons = []
            recordSparklineOnset("重载")
            statusSummary = "已触发热重载"
        }
    }
}
#endif
