#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash-inspired `CurrentOutboundCard` (`26pt` continuous Bento card):
/// soft top-right circular backdrop motif, calm green status capsule (`已连接 · uptime`),
/// bold active exit headline + green RTT capsule, and FlClash's iconic circular Start/Stop
/// hero button (`72–76pt` circle inside a soft concentric halo ring).
public struct CurrentOutboundCard: View {
    public let activeProfileName: String
    public let activeRttMs: Int64?
    public let isRunning: Bool
    public let uptimeSeconds: UInt64
    public let outboundMode: String
    public let restartRequired: Bool
    public let components: RuntimeComponentsSnapshot
    public let hasError: Bool
    public let compact: Bool
    public let onToggleRunning: (() -> Void)?
    public let onOpenProxies: (() -> Void)?
    public let onOpenInbounds: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    public init(
        activeProfileName: String,
        activeRttMs: Int64? = nil,
        isRunning: Bool,
        uptimeSeconds: UInt64 = 0,
        outboundMode: String = "rule",
        restartRequired: Bool = false,
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        hasError: Bool = false,
        compact: Bool = false,
        onToggleRunning: (() -> Void)? = nil,
        onOpenProxies: (() -> Void)? = nil,
        onOpenInbounds: (() -> Void)? = nil
    ) {
        self.activeProfileName = activeProfileName
        self.activeRttMs = activeRttMs
        self.isRunning = isRunning
        self.uptimeSeconds = uptimeSeconds
        self.outboundMode = outboundMode
        self.restartRequired = restartRequired
        self.components = components
        self.hasError = hasError
        self.compact = compact
        self.onToggleRunning = onToggleRunning
        self.onOpenProxies = onOpenProxies
        self.onOpenInbounds = onOpenInbounds
    }

    private var isDirectActive: Bool {
        isRunning && outboundMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "direct"
    }

    private var isDegraded: Bool {
        isRunning && !components.allHealthy
    }

    private var focalTitle: String {
        if isDirectActive { return "直连" }
        return NexusDisplayCopy.outboundTargetDisplayTitle(activeProfileName)
    }

    private var statusTint: Color {
        if hasError { return theme.danger }
        if isDegraded || (isRunning && restartRequired) { return theme.warning }
        if isRunning { return theme.signalEmerald }
        return theme.secondaryInk
    }

    private var statusPillBackground: Color {
        if hasError || isDegraded || (isRunning && restartRequired) || isRunning {
            return statusTint.opacity(theme.pillFillOpacity)
        }
        return theme.wellSurface
    }

    private var statusLabel: String {
        if hasError { return "连接异常" }
        if isDegraded { return "部分异常" }
        if isRunning {
            if uptimeSeconds > 0 {
                return "已连接 · \(NexusDisplayCopy.uptimeText(seconds: uptimeSeconds))"
            }
            return "已连接"
        }
        return "未连接"
    }

    private var backdropMotifColor: Color {
        if hasError {
            return theme.danger.opacity(theme.isDark ? 0.14 : 0.09)
        }
        if isRunning {
            return theme.accentFill.opacity(theme.isDark ? 0.13 : 0.08)
        }
        return theme.wellSurface.opacity(0.9)
    }

    private var heroButtonDiameter: CGFloat {
        compact ? 72 : 76
    }

    private var heroHaloDiameter: CGFloat {
        heroButtonDiameter + 14
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased
        let stackVertically = dynamicTypeSize.isAccessibilitySize

        ZStack(alignment: .topTrailing) {
            Circle()
                .fill(backdropMotifColor)
                .frame(width: compact ? 182 : 204, height: compact ? 182 : 204)
                .offset(x: compact ? 44 : 48, y: compact ? -38 : -44)
                .allowsHitTesting(false)
                .accessibilityHidden(true)

            Group {
                if stackVertically {
                    VStack(alignment: .leading, spacing: 14) {
                        statusCapsule
                        focalHeadlineBlock(maxLines: 2)
                        inboundsQuickButton
                        if onToggleRunning != nil {
                            HStack {
                                Spacer(minLength: 0)
                                circularHeroButton
                            }
                        }
                    }
                } else {
                    HStack(alignment: .center, spacing: 14) {
                        VStack(alignment: .leading, spacing: 10) {
                            statusCapsule
                            Spacer(minLength: 2)
                            focalHeadlineBlock(maxLines: 1)
                            inboundsQuickButton
                            Spacer(minLength: 0)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        if onToggleRunning != nil {
                            circularHeroButton
                        }
                    }
                }
            }
            .padding(compact ? 18 : 22)
        }
        .frame(maxWidth: .infinity, minHeight: stackVertically ? nil : (compact ? 156 : 188), alignment: .leading)
        .background(theme.cardSurface, in: shape)
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    private var statusCapsule: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(statusTint)
                .frame(width: 7, height: 7)
                .accessibilityHidden(true)
            Text(statusLabel)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(statusTint)
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(statusPillBackground, in: Capsule())
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func focalHeadlineBlock(maxLines: Int) -> some View {
        let content = VStack(alignment: .leading, spacing: 6) {
            Text(focalTitle)
                .font((compact ? Font.title2 : Font.title).weight(.bold))
                .foregroundStyle(Color.primary)
                .lineLimit(maxLines)
                .truncationMode(.middle)
                .nexusTooltip(focalTitle)

            if isRunning && !isDirectActive, let rtt = activeRttMs, rtt >= 0 {
                let rttTint = theme.rttColor(latencyMs: rtt, state: "up")
                HStack(spacing: 4) {
                    Image(systemName: NexusPalette.rttSymbol(latencyMs: rtt, state: "up"))
                        .font(.caption2)
                        .accessibilityHidden(true)
                    Text("\(rtt) ms")
                        .font(.caption.weight(.bold).monospacedDigit())
                }
                .foregroundStyle(rttTint)
                .padding(.horizontal, 9)
                .padding(.vertical, 3)
                .background(rttTint.opacity(theme.pillFillOpacity), in: Capsule())
                .accessibilityElement(children: .combine)
                .accessibilityLabel("当前节点延迟 \(rtt) 毫秒")
            }
        }

        if let onOpenProxies, !isDirectActive {
            Button(action: onOpenProxies) {
                content
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("轻点查看或切换节点")
        } else {
            content
        }
    }

    @ViewBuilder
    private var inboundsQuickButton: some View {
        if let onOpenInbounds {
            Button(action: onOpenInbounds) {
                Label("入站与 TUN", systemImage: "slider.horizontal.3")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5)
                    .background(theme.wellSurface, in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
            .accessibilityLabel("调整入站与 TUN 设置")
        }
    }

    @ViewBuilder
    private var circularHeroButton: some View {
        if let onToggleRunning {
            let haloColor: Color = hasError
                ? theme.danger.opacity(0.18)
                : isRunning
                    ? theme.accentFill.opacity(theme.isDark ? 0.22 : 0.14)
                    : theme.wellSurface

            ZStack {
                Circle()
                    .fill(haloColor)
                    .frame(width: heroHaloDiameter, height: heroHaloDiameter)
                    .accessibilityHidden(true)

                Button(action: onToggleRunning) {
                    Image(systemName: hasError ? "arrow.clockwise" : (isRunning ? "stop.fill" : "play.fill"))
                        .font(.system(size: compact ? 24 : 26, weight: .bold))
                        .offset(x: (!isRunning && !hasError) ? 2 : 0)
                        .frame(width: heroButtonDiameter, height: heroButtonDiameter)
                }
                .buttonStyle(
                    FlClashHeroPowerButtonStyle(
                        isRunning: isRunning,
                        hasError: hasError,
                        diameter: heroButtonDiameter
                    )
                )
                .accessibilityLabel(hasError ? "重试连接" : (isRunning ? "停止服务" : "启动服务"))
                #if os(iOS)
                .sensoryFeedback(.impact(weight: .medium), trigger: isRunning)
                #endif
            }
        }
    }
}

private struct FlClashHeroPowerButtonStyle: ButtonStyle {
    let isRunning: Bool
    let hasError: Bool
    let diameter: CGFloat

    func makeBody(configuration: Configuration) -> some View {
        FlClashHeroPowerButtonBody(
            configuration: configuration,
            isRunning: isRunning,
            hasError: hasError,
            diameter: diameter
        )
    }
}

private struct FlClashHeroPowerButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let isRunning: Bool
    let hasError: Bool
    let diameter: CGFloat

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme
    #if os(macOS)
    @State private var isHovered = false
    #endif

    private var fillColor: Color {
        if hasError { return theme.dangerFill }
        if isRunning { return theme.accentFill }
        #if os(macOS)
        return isHovered ? theme.insetSurface : theme.cardSurface
        #else
        return theme.cardSurface
        #endif
    }

    private var inkColor: Color {
        if hasError { return Color.white }
        if isRunning { return theme.accentFillInk }
        return theme.accentText
    }

    private var scaleFactor: CGFloat {
        if reduceMotion { return 1.0 }
        if configuration.isPressed { return 0.93 }
        #if os(macOS)
        if isHovered { return 1.03 }
        #endif
        return 1.0
    }

    var body: some View {
        let increased = contrast == .increased
        configuration.label
            .foregroundStyle(inkColor)
            .frame(width: diameter, height: diameter)
            .background(fillColor, in: Circle())
            .overlay(
                Circle().strokeBorder(
                    (!isRunning && !hasError)
                        ? (increased ? theme.strongBorder : theme.hairlineBorder)
                        : Color.clear,
                    lineWidth: increased ? 1.5 : 1
                )
            )
            .contentShape(Circle())
            #if os(macOS)
            .onHover { isHovered = $0 }
            #endif
            .scaleEffect(scaleFactor)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: configuration.isPressed)
            #if os(macOS)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isHovered)
            #endif
    }
}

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
