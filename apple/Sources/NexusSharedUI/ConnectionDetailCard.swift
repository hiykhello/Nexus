#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash `26pt` continuous-corner Bento detail card for a selected active connection,
/// featuring an `18pt` `wellSurface` metadata group, capsule badges, and a `2pt` dual-tone
/// traffic share micro-bar.
public struct ConnectionDetailCard: View {
    public let detail: ActiveConnectionSnapshot
    public let maxTotalBytes: UInt64
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onClose: (() -> Void)?
    public let onDismiss: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        detail: ActiveConnectionSnapshot,
        maxTotalBytes: UInt64 = 1,
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onClose: (() -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.detail = detail
        self.maxTotalBytes = max(1, maxTotalBytes)
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onClose = onClose
        self.onDismiss = onDismiss
    }

    private var outboundLabel: String {
        let title = detail.outboundDisplayTitle
        return NexusDisplayCopy.outboundTargetDisplayTitle(title.isEmpty ? detail.path : title, fallbackTag: detail.outbound)
    }

    private var targetLabel: String {
        detail.target.isEmpty ? ":\(detail.destinationPort)" : detail.target
    }

    private var routeSummary: String {
        let mode = detail.routeMode.isEmpty ? "" : NexusDisplayCopy.outboundModeTitle(detail.routeMode)
        let rule = detail.routeRule.trimmingCharacters(in: .whitespacesAndNewlines)
        switch (mode.isEmpty, rule.isEmpty) {
        case (false, false): return "\(mode) · \(rule)"
        case (false, true): return mode
        case (true, false): return rule
        case (true, true): return "—"
        }
    }

    private var processSummary: String? {
        let path = detail.processPath.trimmingCharacters(in: .whitespacesAndNewlines)
        switch (path.isEmpty, detail.sourceUid) {
        case (false, let uid?): return "\(path) (\(uid))"
        case (false, nil): return path
        case (true, let uid?): return "UID \(uid)"
        case (true, nil): return nil
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
            traceTimelineGroup
            metadataWellGroup
            footerActions
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Text("#\(detail.id)")
                    .font(.caption.weight(.bold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(theme.wellSurface, in: Capsule())

                ConnectionOutboundCapsule(conn: detail)

                Text(detail.protocolName.isEmpty ? "TCP" : detail.protocolName.uppercased())
                    .font(.caption2.weight(.semibold).monospaced())
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(theme.wellSurface, in: Capsule())

                Spacer(minLength: 4)

                if let onDismiss {
                    Button(action: onDismiss) {
                        Image(systemName: "xmark")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(theme.secondaryInk)
                            #if os(iOS)
                            .frame(width: 30, height: 30)
                            .background(theme.wellSurface, in: Circle())
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(Rectangle())
                            #else
                            .frame(width: 28, height: 28)
                            .background(theme.wellSurface, in: Circle())
                            .contentShape(Circle())
                            #endif
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("关闭详情")
                }
            }

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(targetLabel)
                    .font(.headline.weight(.bold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Spacer(minLength: 4)
                Text(ConnectionDurationFormat.format(detail.durationMs))
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(theme.wellSurface, in: Capsule())
            }
        }
    }

    private var traceTimelineGroup: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let inbound = NexusDisplayCopy.connectionInboundLabel(inbound: detail.inbound, listener: detail.listener)
        let proto = detail.protocolName.isEmpty ? "TCP" : detail.protocolName.uppercased()
        let isDirect = detail.outbound.lowercased() == "direct" || detail.path.lowercased() == "direct"

        return VStack(alignment: .leading, spacing: 0) {
            traceStepRow(label: "入站", value: inbound, dotColor: theme.secondaryInk, accent: false, isLast: false)
            traceStepRow(label: "协议", value: proto, dotColor: theme.accentFill, accent: false, isLast: false)
            traceStepRow(label: "规则", value: routeSummary, dotColor: theme.accentFill, accent: false, isLast: false)
            traceStepRow(label: "出站", value: outboundLabel, dotColor: isDirect ? theme.signalEmerald : theme.accentFill, accent: true, isLast: true)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(theme.wellSurface, in: shape)
    }

    private func traceStepRow(label: String, value: String, dotColor: Color, accent: Bool, isLast: Bool) -> some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(spacing: 0) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 6, height: 6)
                    .padding(.top, 5)
                if !isLast {
                    Rectangle()
                        .fill(theme.hairlineBorder)
                        .frame(width: 1.5, height: 14)
                }
            }
            .frame(width: 10)

            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
                .frame(width: 34, alignment: .leading)
                .padding(.top, 1)

            Text(value)
                .font(.caption.weight(accent ? .bold : .semibold).monospaced())
                .foregroundStyle(accent ? theme.accentText : Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var metadataWellGroup: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased
        let source = detail.source.isEmpty ? "—" : detail.source

        return VStack(alignment: .leading, spacing: 10) {
            metadataRow(label: "来源", value: source)
            if let processSummary {
                hairlineSeparator
                metadataRow(label: "进程", value: processSummary)
            }
            hairlineSeparator
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Text("流量")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(theme.secondaryInk)
                    Spacer(minLength: 4)
                    Text("↓ \(NexusByteFormat.bytes(detail.downloadBytes))")
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(theme.rxLine)
                    Text("↑ \(NexusByteFormat.bytes(detail.uploadBytes))")
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(theme.txLine)
                }
                TrafficShareMicroBar(
                    uploadBytes: detail.uploadBytes,
                    downloadBytes: detail.downloadBytes,
                    maxTotalBytes: maxTotalBytes
                )
            }
        }
        .padding(14)
        .background(theme.wellSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : Color.clear,
                lineWidth: 1.5
            )
        )
    }

    private func metadataRow(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(Color.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var hairlineSeparator: some View {
        Rectangle()
            .fill(theme.hairlineBorder)
            .frame(height: 0.75)
    }

    @ViewBuilder
    private var footerActions: some View {
        let hasDiagnose = onDiagnoseDomain != nil && !detail.target.isEmpty
        if hasDiagnose || onClose != nil {
            HStack(spacing: 8) {
                if let onDiagnoseDomain, !detail.target.isEmpty {
                    Button {
                        onDiagnoseDomain(detail.target)
                    } label: {
                        Label("诊断域名", systemImage: "magnifyingglass")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.accentText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .frame(maxWidth: .infinity)
                            .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                    }
                    .buttonStyle(NexusPillButtonStyle())
                }

                if let onClose {
                    Button(role: .destructive, action: onClose) {
                        Label("断开连接", systemImage: "xmark.circle")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.danger)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .frame(maxWidth: .infinity)
                            .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
                    }
                    .buttonStyle(NexusPillButtonStyle())
                }
            }
        }
    }
}
#endif
