import Foundation

/// Outcome of a live configuration reload attempt, distinguishing live activation from
/// restart-required or failed reloads.
public enum ReloadApplyOutcome: Sendable, Equatable {
    case appliedLive
    case restartRequired
    case failed
}

/// Outcome of attempting to replay persisted raw-config group selections against the live core.
public enum RawSelectionReplayStatus: Sendable, Equatable {
    case completedEmpty
    case completedApplied(appliedCount: Int, skippedCount: Int)
    case retryableReadError
    case retryableApplyFailure(appliedCount: Int)
    case cancelled

    /// Only genuine empty selection sets or fully applied/superseded replays may mark the
    /// raw config as restored; DB read errors and live apply failures MUST stay retryable.
    public var shouldMarkRestored: Bool {
        switch self {
        case .completedEmpty, .completedApplied:
            return true
        case .retryableReadError, .retryableApplyFailure, .cancelled:
            return false
        }
    }
}

/// Pure, unit-testable policy governing raw-config selector replay retryability and
/// post-reload activation ordering.
public enum RawSelectionReplayPolicy {
    /// Raw-config selector replay MUST run ONLY after confirmed live raw-mode reload activation.
    public static func shouldReplayAfterRawActivation(reloadOutcome: ReloadApplyOutcome) -> Bool {
        reloadOutcome == .appliedLive
    }

    /// Loads persisted raw-config group selections and replays them in deterministic key order.
    /// Distinguishes DB read failures (`.retryableReadError`) from a genuine empty selection set
    /// (`.completedEmpty`), and keeps failed live applies retryable (`.retryableApplyFailure`).
    public static func executeReplay(
        loadSelections: @Sendable () async throws -> [String: String],
        isStillCurrent: @Sendable () async -> Bool,
        applySelection: @Sendable (_ groupTag: String, _ memberTag: String) async -> Bool?
    ) async -> RawSelectionReplayStatus {
        let saved: [String: String]
        do {
            saved = try await loadSelections()
        } catch is CancellationError {
            return .cancelled
        } catch {
            return .retryableReadError
        }

        guard !Task.isCancelled, await isStillCurrent() else {
            return .cancelled
        }
        if saved.isEmpty {
            return .completedEmpty
        }

        var appliedCount = 0
        var skippedCount = 0
        var anyFailed = false

        for (groupTag, memberTag) in saved.sorted(by: { $0.key < $1.key }) {
            guard !Task.isCancelled, await isStillCurrent() else {
                return .cancelled
            }
            switch await applySelection(groupTag, memberTag) {
            case .some(true):
                appliedCount += 1
            case .none:
                skippedCount += 1
            case .some(false):
                anyFailed = true
            }
        }

        guard !Task.isCancelled, await isStillCurrent() else {
            return .cancelled
        }
        if anyFailed {
            return .retryableApplyFailure(appliedCount: appliedCount)
        }
        if appliedCount > 0 || skippedCount > 0 {
            return .completedApplied(appliedCount: appliedCount, skippedCount: skippedCount)
        }
        return .retryableApplyFailure(appliedCount: 0)
    }
}
