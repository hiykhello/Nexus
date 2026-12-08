#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Full-width Hero Control Card (`16pt` border-first continuous card):
/// left circular `power` toggle anchor, focal status/node/subtitle middle stack,
/// right 3-row monospaced-digit telemetry (`延迟 / 监听 / 时长`), and embedded
/// concentric `路由模式` segmented bar (`12pt` well -> `9pt` active pill).
public struct CurrentOutboundCard: View {
    public let activeProfileName: String
    public let activeRttMs: Int64?
    public let isRunning: Bool
    public let uptimeSeconds: UInt64
    public let outboundMode: String
    public let subtitleText: String?
    public let listenSummary: String?
    public let restartRequired: Bool
    public let components: RuntimeComponentsSnapshot
    public let hasError: Bool
    public let compact: Bool
    public let onToggleRunning: (() -> Void)?
    public let onSelectMode: ((String) -> Void)?
    public let onProbeActive: (() -> Void)?
    public let onOpenProxies: (() -> Void)?

    @State private var copiedListen: Bool = false
    @State private var listenCopyNonce: Int = 0
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    public init(
        activeProfileName: String,
        activeRttMs: Int64? = nil,
        isRunning: Bool,
        uptimeSeconds: UInt64 = 0,
        outboundMode: String = "rule",
        subtitleText: String? = nil,
        listenSummary: String? = nil,
        restartRequired: Bool = false,
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        hasError: Bool = false,
        compact: Bool = false,
        onToggleRunning: (() -> Void)? = nil,
        onSelectMode: ((String) -> Void)? = nil,
        onProbeActive: (() -> Void)? = nil,
        onOpenProxies: (() -> Void)? = nil
    ) {
        self.activeProfileName = activeProfileName
        self.activeRttMs = activeRttMs
        self.isRunning = isRunning
        self.uptimeSeconds = uptimeSeconds
        self.outboundMode = outboundMode
        self.subtitleText = subtitleText
        self.listenSummary = listenSummary
        self.restartRequired = restartRequired
        self.components = components
        self.hasError = hasError
        self.compact = compact
        self.onToggleRunning = onToggleRunning
        self.onSelectMode = onSelectMode
        self.onProbeActive = onProbeActive
        self.onOpenProxies = onOpenProxies
    }

    private var normalizedMode: String {
        let lower = outboundMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "global" || lower == "direct" { return lower }
        return "rule"
    }

    private var isDirectActive: Bool {
        isRunning && normalizedMode == "direct"
    }

    private var isDegraded: Bool {
        isRunning && !components.allHealthy
    }

    private var focalTitle: String {
        if isDirectActive { return "直连" }
        return NexusDisplayCopy.outboundTargetDisplayTitle(activeProfileName)
    }

    private var resolvedSubtitle: String {
        if isDirectActive { return "直连出口" }
        if let subtitleText, !subtitleText.isEmpty { return subtitleText }
        return isRunning ? "核心运行中" : "待机"
    }

    private var statusTint: Color {
        if hasError { return theme.danger }
        if isDegraded || (isRunning && restartRequired) { return theme.warning }
        if isRunning { return theme.signalEmerald }
        return theme.secondaryInk
    }

    private var statusLabel: String {
        if hasError { return "连接异常" }
        if isDegraded { return "部分异常" }
        if isRunning { return "已连接" }
        return "已停止"
    }

    private var heroButtonDiameter: CGFloat {
        compact ? 56 : 64
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased
        let stackVertically = dynamicTypeSize.isAccessibilitySize
        let showRightMeta = !compact && !stackVertically

        VStack(alignment: .leading, spacing: compact ? 14 : 18) {
            // Top Row: Power Anchor + Focal Node + Right Telemetry
            if stackVertically {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .center, spacing: 14) {
                        circularPowerButton
                        focalMiddleBlock(maxLines: 2, showInlineRtt: true)
                    }
                }
            } else {
                HStack(alignment: .center, spacing: compact ? 14 : 20) {
                    circularPowerButton
                    focalMiddleBlock(maxLines: 1, showInlineRtt: !showRightMeta)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if showRightMeta {
                        rightTelemetryColumn
                            .frame(minWidth: 184, alignment: .trailing)
                    }
                }
            }

            // Embedded Concentric Routing Mode Selector
            if let onSelectMode {
                VStack(alignment: .leading, spacing: 7) {
                    Text("路由模式")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)

                    EmbeddedModeSelector(
                        activeMode: normalizedMode,
                        compact: compact,
                        onSelect: onSelectMode
                    )
                    .frame(maxWidth: compact ? .infinity : 340, alignment: .leading)
                }
            }
        }
        .padding(compact ? 16 : 22)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
        .task(id: listenCopyNonce) {
            guard listenCopyNonce > 0 else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            copiedListen = false
        }
    }

    @ViewBuilder
    private var circularPowerButton: some View {
        if let onToggleRunning {
            Button(action: onToggleRunning) {
                Image(systemName: hasError ? "arrow.clockwise" : "power")
                    .font(.system(size: compact ? 22 : 25, weight: .semibold))
                    .frame(width: heroButtonDiameter, height: heroButtonDiameter)
            }
            .buttonStyle(
                HeroPowerButtonStyle(
                    isRunning: isRunning,
                    hasError: hasError,
                    diameter: heroButtonDiameter
                )
            )
            .accessibilityLabel(hasError ? "重试连接" : (isRunning ? "断开连接" : "启动连接"))
            #if os(iOS)
            .sensoryFeedback(.impact(weight: .medium), trigger: isRunning)
            #endif
        }
    }

    private func focalMiddleBlock(maxLines: Int, showInlineRtt: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 7) {
                Circle()
                    .fill(statusTint)
                    .frame(width: 8, height: 8)
                    .accessibilityHidden(true)
                Text(statusLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(hasError || isDegraded ? statusTint : theme.secondaryInk)
                    .lineLimit(1)

                if showInlineRtt && isRunning && !isDirectActive, let rtt = activeRttMs, rtt >= 0 {
                    Text("\(rtt) ms")
                        .font(.caption.weight(.bold).monospacedDigit())
                        .foregroundStyle(theme.rttColor(latencyMs: rtt, state: "up"))
                }
            }

            let titleLabel = Text(focalTitle)
                .font((compact ? Font.title3 : Font.title2).weight(.bold))
                .foregroundStyle(Color.primary)
                .lineLimit(maxLines)
                .truncationMode(.middle)
                .nexusTooltip(focalTitle)

            if let onOpenProxies, !isDirectActive {
                Button(action: onOpenProxies) {
                    titleLabel.contentShape(Rectangle())
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 6))
                .accessibilityHint("轻点查看或切换节点")
            } else {
                titleLabel
            }

            Text(resolvedSubtitle)
                .font(.caption)
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
        }
    }

    private var rightTelemetryColumn: some View {
        VStack(spacing: 2) {
            let canProbe = isRunning && !isDirectActive && onProbeActive != nil
            metaRow(
                label: "延迟",
                value: (isRunning && !isDirectActive && (activeRttMs ?? -1) >= 0) ? "\(activeRttMs ?? 0) ms" : "--",
                valueColor: (isRunning && !isDirectActive && (activeRttMs ?? -1) >= 0)
                    ? theme.rttColor(latencyMs: activeRttMs, state: "up")
                    : theme.secondaryInk,
                accessibilityHint: canProbe ? "轻点测速当前节点" : nil,
                tooltip: canProbe ? "点击测速当前节点" : nil,
                action: (isRunning && !isDirectActive) ? onProbeActive : nil
            )
            if let listen = listenSummary, !listen.isEmpty {
                metaRow(
                    label: "监听",
                    value: copiedListen ? "已复制" : listen,
                    valueColor: copiedListen ? theme.signalEmerald : Color.primary,
                    accessibilityHint: "轻点复制监听地址",
                    tooltip: copiedListen ? "已复制监听地址" : "点击复制监听地址",
                    action: {
                        NexusByteFormat.copyToClipboard(listen)
                        copiedListen = true
                        listenCopyNonce &+= 1
                    }
                )
            }
            metaRow(
                label: "时长",
                value: (isRunning && uptimeSeconds > 0) ? NexusDisplayCopy.uptimeText(seconds: uptimeSeconds) : "--",
                valueColor: theme.secondaryInk,
                action: nil
            )
        }
    }

    @ViewBuilder
    private func metaRow(
        label: String,
        value: String,
        valueColor: Color,
        accessibilityHint: String? = nil,
        tooltip: String? = nil,
        action: (() -> Void)?
    ) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6, style: .continuous)
        let row = HStack(spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(theme.secondaryInk)
            Spacer(minLength: 6)
            Text(value)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(valueColor)
                .lineLimit(1)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .contentShape(shape)

        if let action {
            Button(action: action) { row }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 6))
                .nexusTooltip(tooltip ?? "")
                .accessibilityHint(accessibilityHint ?? "")
        } else {
            row
        }
    }
}

private struct EmbeddedModeSelector: View {
    let activeMode: String
    let compact: Bool
    let onSelect: (String) -> Void

    @Environment(\.nexusTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let modes: [(id: String, title: String)] = [
        ("rule", "规则"),
        ("global", "全局"),
        ("direct", "直连"),
    ]

    var body: some View {
        let wellShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        HStack(spacing: 3) {
            ForEach(Self.modes, id: \.id) { item in
                let active = activeMode == item.id
                let pillShape = RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous)
                Button {
                    onSelect(item.id)
                } label: {
                    Text(item.title)
                        .font(.subheadline.weight(active ? .bold : .medium))
                        .foregroundStyle(active ? theme.accentFillInk : theme.secondaryInk)
                        .frame(maxWidth: .infinity)
                        #if os(iOS)
                        .frame(minHeight: 44)
                        #else
                        .frame(minHeight: 32)
                        #endif
                        .background(active ? theme.accentFill : Color.clear, in: pillShape)
                        .contentShape(pillShape)
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.control))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: activeMode)
                .accessibilityAddTraits(active ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: wellShape)
        .overlay(wellShape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: activeMode)
        #endif
    }
}

private struct HeroPowerButtonStyle: ButtonStyle {
    let isRunning: Bool
    let hasError: Bool
    let diameter: CGFloat

    func makeBody(configuration: Configuration) -> some View {
        HeroPowerButtonBody(
            configuration: configuration,
            isRunning: isRunning,
            hasError: hasError,
            diameter: diameter
        )
    }
}

private struct HeroPowerButtonBody: View {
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
        return isHovered ? theme.insetSurface : theme.wellSurface
        #else
        return theme.wellSurface
        #endif
    }

    private var inkColor: Color {
        if hasError { return Color.white }
        if isRunning { return theme.accentFillInk }
        return theme.secondaryInk
    }

    private var scaleFactor: CGFloat {
        if reduceMotion { return 1.0 }
        if configuration.isPressed { return 0.94 }
        #if os(macOS)
        if isHovered { return 1.025 }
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
                    lineWidth: increased ? 1.5 : 1.25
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
#endif
