#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Calm, single-focal-point Apple HIG Overview header shared between macOS and iOS:
/// left side shows live status dot + uptime + prominent active exit title + quiet inline RTT;
/// right side shows native `规则 | 全局 | 直连` segmented picker + compact native start/stop control.
public struct OverviewHeaderControls: View {
    public let activeProfileName: String
    public let activeRttMs: Int64?
    public let isRunning: Bool
    public let uptimeSeconds: UInt64
    public let outboundMode: String
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot
    public let cacheActionMessage: String?
    public let actionErrorMessage: String?
    public let onSelectMode: (String) -> Void
    public let onToggleRunning: (() -> Void)?
    public let onDismissError: () -> Void
    public let onRetryError: (() -> Void)?
    @Environment(\.nexusTheme) private var theme

    public init(
        activeProfileName: String,
        activeRttMs: Int64? = nil,
        isRunning: Bool,
        uptimeSeconds: UInt64 = 0,
        outboundMode: String,
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        cacheActionMessage: String? = nil,
        actionErrorMessage: String? = nil,
        onSelectMode: @escaping (String) -> Void,
        onToggleRunning: (() -> Void)? = nil,
        onDismissError: @escaping () -> Void = {},
        onRetryError: (() -> Void)? = nil
    ) {
        self.activeProfileName = activeProfileName
        self.activeRttMs = activeRttMs
        self.isRunning = isRunning
        self.uptimeSeconds = uptimeSeconds
        self.outboundMode = outboundMode
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
        self.cacheActionMessage = cacheActionMessage
        self.actionErrorMessage = actionErrorMessage
        self.onSelectMode = onSelectMode
        self.onToggleRunning = onToggleRunning
        self.onDismissError = onDismissError
        self.onRetryError = onRetryError
    }

    private var normalizedExitName: String {
        NexusDisplayCopy.outboundTargetDisplayTitle(activeProfileName)
    }

    private var statusDotColor: Color {
        if !isRunning { return theme.secondaryInk }
        return components.allHealthy ? theme.signalEmerald : theme.danger
    }

    private var statusLabel: String {
        if !isRunning { return "已停止" }
        return components.allHealthy ? "运行中" : "部分异常"
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .bottom, spacing: 16) {
                    focalTitleBlock
                    Spacer(minLength: 12)
                    HStack(spacing: 10) {
                        modePicker
                            .frame(minWidth: 168, idealWidth: 192, maxWidth: 216)
                        startStopButton
                    }
                }
                VStack(alignment: .leading, spacing: 12) {
                    focalTitleBlock
                    HStack(spacing: 10) {
                        modePicker
                        startStopButton
                    }
                }
            }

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

    private var focalTitleBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 7, height: 7)
                    .accessibilityHidden(true)
                Text(statusLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(theme.secondaryInk)
                if isRunning {
                    Text(NexusDisplayCopy.uptimeText(seconds: uptimeSeconds))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                }
            }
            .accessibilityElement(children: .combine)

            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(normalizedExitName)
                    .font(.title.weight(.semibold))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .nexusTooltip(normalizedExitName)
                if let rtt = activeRttMs, rtt >= 0 {
                    Text("\(rtt) ms")
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(theme.rttColor(latencyMs: rtt, state: isRunning ? "up" : "idle"))
                        .lineLimit(1)
                        .accessibilityLabel("延迟 \(rtt) 毫秒")
                }
            }
        }
    }

    private var modePicker: some View {
        Picker("出站模式", selection: Binding(
            get: { outboundMode },
            set: { onSelectMode($0) }
        )) {
            Text("规则").tag("rule")
            Text("全局").tag("global")
            Text("直连").tag("direct")
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: outboundMode)
        #endif
    }

    @ViewBuilder
    private var startStopButton: some View {
        if let onToggleRunning {
            if isRunning {
                Button(action: onToggleRunning) {
                    Label("停止", systemImage: "stop.fill")
                }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
                .accessibilityLabel("停止服务")
            } else {
                Button(action: onToggleRunning) {
                    Label("启动", systemImage: "play.fill")
                }
                .buttonStyle(NexusProminentButtonStyle())
                .accessibilityLabel("启动服务")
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
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer(minLength: 4)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(accent.opacity(theme.pillFillOpacity), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}
#endif
