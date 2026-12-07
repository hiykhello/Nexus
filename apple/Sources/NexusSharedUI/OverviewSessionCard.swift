#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Right-hand (~38%) Session Overview & Direct Actionable Ingress/TUN Adjustment Card.
/// Uses crisp left-label / right-monospaced-digit scan rows and interactive detail triggers
/// (never passive read-only status capsules).
public struct OverviewSessionCard: View {
    public let activeSessions: UInt64
    public let uploadTotalBytes: UInt64
    public let downloadTotalBytes: UInt64
    public let rulesCount: Int
    public let tunEnabled: Bool
    public let tunSummary: String
    public let inboundsActive: Bool
    public let inboundsSummary: String
    public let showLocalInbounds: Bool
    public let compact: Bool
    public let onOpenConnections: (() -> Void)?
    public let onOpenRouting: (() -> Void)?
    public let onOpenTunSettings: (() -> Void)?
    public let onOpenInboundsSettings: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        activeSessions: UInt64,
        uploadTotalBytes: UInt64,
        downloadTotalBytes: UInt64,
        rulesCount: Int,
        tunEnabled: Bool,
        tunSummary: String,
        inboundsActive: Bool = false,
        inboundsSummary: String = "未开启",
        showLocalInbounds: Bool = true,
        compact: Bool = false,
        onOpenConnections: (() -> Void)? = nil,
        onOpenRouting: (() -> Void)? = nil,
        onOpenTunSettings: (() -> Void)? = nil,
        onOpenInboundsSettings: (() -> Void)? = nil
    ) {
        self.activeSessions = activeSessions
        self.uploadTotalBytes = uploadTotalBytes
        self.downloadTotalBytes = downloadTotalBytes
        self.rulesCount = rulesCount
        self.tunEnabled = tunEnabled
        self.tunSummary = tunSummary
        self.inboundsActive = inboundsActive
        self.inboundsSummary = inboundsSummary
        self.showLocalInbounds = showLocalInbounds
        self.compact = compact
        self.onOpenConnections = onOpenConnections
        self.onOpenRouting = onOpenRouting
        self.onOpenTunSettings = onOpenTunSettings
        self.onOpenInboundsSettings = onOpenInboundsSettings
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased

        VStack(alignment: .leading, spacing: 10) {
            Text("会话概况")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Color.primary)

            VStack(spacing: 4) {
                kvRow(label: "活跃连接", value: "\(activeSessions)", action: onOpenConnections)
                kvRow(
                    label: "本会话总计",
                    value: "↑ \(NexusByteFormat.bytes(uploadTotalBytes))  ↓ \(NexusByteFormat.bytes(downloadTotalBytes))",
                    action: nil
                )
                kvRow(
                    label: "规则规模",
                    value: rulesCount > 0 ? "\(rulesCount) 条" : "--",
                    action: onOpenRouting
                )
            }

            Spacer(minLength: 4)

            Rectangle()
                .fill(theme.hairlineBorder)
                .frame(height: 1)

            VStack(spacing: 8) {
                if let onOpenTunSettings {
                    ActionIngressButton(
                        title: "TUN 模式",
                        summary: tunSummary,
                        active: tunEnabled,
                        dotColor: theme.signalEmerald,
                        action: onOpenTunSettings
                    )
                }

                if showLocalInbounds, let onOpenInboundsSettings {
                    ActionIngressButton(
                        title: "Mixed / HTTP / SOCKS5",
                        summary: inboundsSummary,
                        active: inboundsActive,
                        dotColor: theme.accentFill,
                        action: onOpenInboundsSettings
                    )
                } else if let onOpenRouting {
                    ActionIngressButton(
                        title: "路由与 DNS",
                        summary: rulesCount > 0 ? "\(rulesCount) 条" : "配置",
                        active: rulesCount > 0,
                        dotColor: theme.accentFill,
                        action: onOpenRouting
                    )
                }
            }
        }
        .padding(compact ? 16 : 20)
        .frame(maxWidth: .infinity, minHeight: compact ? nil : 256, alignment: .topLeading)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    @ViewBuilder
    private func kvRow(label: String, value: String, action: (() -> Void)?) -> some View {
        let row = HStack(spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
            Spacer(minLength: 6)
            Text(value)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 5)
        .contentShape(Rectangle())

        if let action {
            Button(action: action) {
                row
            }
            .buttonStyle(.plain)
            #if os(iOS)
            .frame(minHeight: 36)
            #endif
        } else {
            row
        }
    }
}

private struct ActionIngressButton: View {
    let title: String
    let summary: String
    let active: Bool
    let dotColor: Color
    let action: () -> Void

    @Environment(\.nexusTheme) private var theme

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        Button(action: action) {
            HStack(spacing: 8) {
                Circle()
                    .fill(active ? dotColor : theme.secondaryInk.opacity(0.45))
                    .frame(width: 7, height: 7)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                Spacer(minLength: 6)
                Text(summary)
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(theme.secondaryInk)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .frame(minHeight: 38)
            #endif
            .background(theme.wellSurface, in: shape)
            .overlay(shape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
            .contentShape(shape)
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 10))
        .accessibilityLabel("\(title)，\(summary)")
        .accessibilityHint("轻点进入详细参数调整")
    }
}

/// Conditional single-line onboarding bar shown ONLY when workspace has zero nodes.
public struct OverviewEmptyNodesStrip: View {
    public let onImportClipboard: (String) -> Void
    public let onOpenProxies: () -> Void

    @Environment(\.nexusTheme) private var theme

    public init(
        onImportClipboard: @escaping (String) -> Void,
        onOpenProxies: @escaping () -> Void
    ) {
        self.onImportClipboard = onImportClipboard
        self.onOpenProxies = onOpenProxies
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        HStack(spacing: 10) {
            Text("暂无节点")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
            Spacer(minLength: 8)
            Button("粘贴导入") {
                if let raw = NexusByteFormat.readClipboardString(), !raw.isEmpty {
                    onImportClipboard(raw)
                }
            }
            .buttonStyle(NexusProminentButtonStyle())
            Button("前往代理", action: onOpenProxies)
                .buttonStyle(.bordered)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(theme.cardSurface, in: shape)
        .overlay(shape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
    }
}
#endif
