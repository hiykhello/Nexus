#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Conditional runtime-health, error, and cache status banners shown ONLY when active.
public struct OverviewNoticesStack: View {
    public let isRunning: Bool
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot
    public let cacheActionMessage: String?
    public let actionErrorMessage: String?
    public let onDismissError: () -> Void
    public let onRetryError: (() -> Void)?
    @Environment(\.nexusTheme) private var theme

    public init(
        isRunning: Bool,
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        cacheActionMessage: String? = nil,
        actionErrorMessage: String? = nil,
        onDismissError: @escaping () -> Void = {},
        onRetryError: (() -> Void)? = nil
    ) {
        self.isRunning = isRunning
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
        self.cacheActionMessage = cacheActionMessage
        self.actionErrorMessage = actionErrorMessage
        self.onDismissError = onDismissError
        self.onRetryError = onRetryError
    }

    private var hasAnyNotice: Bool {
        (isRunning && (restartRequired || !components.allHealthy))
            || (actionErrorMessage?.isEmpty == false)
            || (cacheActionMessage?.isEmpty == false)
    }

    public var body: some View {
        if hasAnyNotice {
            VStack(alignment: .leading, spacing: 10) {
                if isRunning && (restartRequired || !components.allHealthy) {
                    RuntimeHealthNoticeBanner(
                        restartRequired: restartRequired,
                        restartReasons: restartReasons,
                        components: components
                    )
                }

                if let err = actionErrorMessage, !err.isEmpty {
                    ActionErrorBanner(
                        message: err,
                        flush: false,
                        onRetry: onRetryError,
                        onDismiss: onDismissError
                    )
                }

                if let msg = cacheActionMessage, !msg.isEmpty {
                    Text(msg)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }
            }
        }
    }
}

/// Concise runtime-health / restart-required notice rendered ONLY when degraded or restart is needed.
private struct RuntimeHealthNoticeBanner: View {
    let restartRequired: Bool
    let restartReasons: [String]
    let components: RuntimeComponentsSnapshot
    @Environment(\.nexusTheme) private var theme

    private var isDegraded: Bool { !components.allHealthy }
    private var accent: Color { isDegraded ? theme.danger : theme.warning }

    private var summaryText: String {
        var parts: [String] = []
        if isDegraded {
            let degraded = components.degradedSummaries
            parts.append(degraded.isEmpty ? "部分异常" : degraded.joined(separator: "、"))
        }
        if restartRequired {
            if restartReasons.isEmpty {
                parts.append("需重启生效")
            } else {
                let names = restartReasons.map(NexusDisplayCopy.restartReasonTitle).joined(separator: "、")
                parts.append("需重启生效（\(names)）")
            }
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: isDegraded ? "exclamationmark.octagon.fill" : "arrow.clockwise.circle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(accent)
                .accessibilityHidden(true)
            Text(summaryText)
                .font(.caption.weight(.medium))
                .foregroundStyle(Color.primary)
                .lineLimit(2)
            Spacer(minLength: 4)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(accent.opacity(theme.pillFillOpacity), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}
#endif
