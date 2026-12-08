#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Pure human-readable connection duration formatter (`480 ms`, `1.2s`, `04:12`, `1h 05m`).
internal enum ConnectionDurationFormat {
    static func format(_ durationMs: UInt64) -> String {
        if durationMs < 1000 {
            return "\(durationMs) ms"
        }
        if durationMs < 59_950 {
            let tenths = (durationMs + 50) / 100
            return "\(tenths / 10).\(tenths % 10)s"
        }
        let totalSeconds = durationMs >= 60_000 ? durationMs / 1000 : 60
        let hours = totalSeconds / 3600
        let minutes = (totalSeconds % 3600) / 60
        let seconds = totalSeconds % 60
        let mm = minutes < 10 ? "0\(minutes)" : "\(minutes)"
        if hours > 0 {
            return "\(hours)h \(mm)m"
        }
        let ss = seconds < 10 ? "0\(seconds)" : "\(seconds)"
        return "\(mm):\(ss)"
    }
}

/// Semantic outbound pill shared between connection row cards and connection detail views:
/// localizes `direct` -> `直连` (Signal Emerald), `block`/`reject` -> `拦截` (Danger),
/// and normalizes canonical `proxy` / `"Proxy"` -> `默认`.
internal struct ConnectionOutboundCapsule: View {
    let conn: ActiveConnectionSnapshot
    @Environment(\.nexusTheme) private var theme

    private enum OutboundSemantics {
        case direct
        case block
        case proxy(String)
    }

    private var semantics: OutboundSemantics {
        let lowerOut = conn.outbound.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerPath = conn.path.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lowerOut == "direct" || lowerPath == "direct" {
            return .direct
        }
        if lowerOut == "block" || lowerOut == "reject" || lowerPath == "block" || lowerPath == "reject" {
            return .block
        }
        let title = conn.outboundDisplayTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        if !title.isEmpty {
            return .proxy(NexusDisplayCopy.outboundTargetDisplayTitle(title, fallbackTag: conn.outbound))
        }
        let fallback = conn.path.trimmingCharacters(in: .whitespacesAndNewlines)
        return .proxy(fallback.isEmpty ? "默认" : NexusDisplayCopy.outboundTargetDisplayTitle(fallback))
    }

    var body: some View {
        switch semantics {
        case .direct:
            capsuleBadge(title: "直连", tint: theme.signalEmerald, fill: theme.signalEmerald.opacity(theme.pillFillOpacity))
        case .block:
            capsuleBadge(title: "拦截", tint: theme.danger, fill: theme.danger.opacity(theme.pillFillOpacity))
        case .proxy(let title):
            capsuleBadge(title: title, tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
        }
    }

    private func capsuleBadge(title: String, tint: Color, fill: Color) -> some View {
        Text(title)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 3)
            .background(fill, in: Capsule())
            .lineLimit(1)
            .truncationMode(.middle)
            .nexusTooltip(title)
    }
}

/// FlClash `16pt` continuous-corner tonal connection row card rendered inside the `26pt` Bento container
/// across both macOS and iOS (zero harsh flat table lines or zebra stripes).
internal struct ConnectionRowCard: View {
    let conn: ActiveConnectionSnapshot
    let maxTotalBytes: UInt64
    let isSelected: Bool
    let onSelect: () -> Void
    let onClose: () -> Void

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    private var targetText: String {
        conn.target.isEmpty ? ":\(conn.destinationPort)" : conn.target
    }

    private var inboundText: String {
        NexusDisplayCopy.connectionInboundLabel(inbound: conn.inbound, listener: conn.listener)
    }

    private var protocolBadge: String {
        let trimmed = conn.protocolName.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "TCP" : trimmed.uppercased()
    }

    private var metadataLine: String {
        var parts: [String] = [inboundText, ConnectionDurationFormat.format(conn.durationMs)]
        let rule = conn.routeRule.trimmingCharacters(in: .whitespacesAndNewlines)
        if !rule.isEmpty {
            parts.append(rule)
        }
        let proc = conn.processPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !proc.isEmpty {
            let shortName = URL(fileURLWithPath: proc).lastPathComponent
            parts.append(shortName.isEmpty ? proc : shortName)
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let increased = contrast == .increased
        let borderColor: Color = isSelected
            ? theme.accentFill
            : (increased ? theme.strongBorder : Color.clear)
        let borderWidth: CGFloat = (isSelected || increased) ? 1.5 : 0.75

        HStack(alignment: .center, spacing: 8) {
            Button(action: onSelect) {
                VStack(alignment: .leading, spacing: 8) {
                    if dynamicTypeSize.isAccessibilitySize {
                        VStack(alignment: .leading, spacing: 6) {
                            headerIdentity
                            trafficReadout
                        }
                    } else {
                        HStack(alignment: .center, spacing: 10) {
                            headerIdentity
                            Spacer(minLength: 6)
                            trafficReadout
                        }
                    }

                    Text(metadataLine)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    TrafficShareMicroBar(
                        uploadBytes: conn.uploadBytes,
                        downloadBytes: conn.downloadBytes,
                        maxTotalBytes: maxTotalBytes
                    )
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(shape)
            }
            .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.proxyCard))

            ConnectionRowCloseButton(onClose: onClose)
                .padding(.trailing, 10)
        }
        .background(
            ZStack {
                shape.fill(isSelected ? theme.cardSurface : theme.wellSurface)
                if isSelected {
                    shape.fill(theme.accentFill.opacity(theme.isDark ? 0.16 : 0.10))
                }
            }
        )
        .clipShape(shape)
        .overlay(shape.strokeBorder(borderColor, lineWidth: borderWidth))
        .accessibilityElement(children: .contain)
    }

    private var headerIdentity: some View {
        HStack(spacing: 7) {
            ConnectionOutboundCapsule(conn: conn)

            Text(protocolBadge)
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.secondaryInk)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(theme.insetSurface, in: Capsule())
                .lineLimit(1)

            Text(targetText)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .nexusTooltip(targetText)
        }
    }

    private var trafficReadout: some View {
        HStack(spacing: 10) {
            Text("↓ \(NexusByteFormat.bytes(conn.downloadBytes))")
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(theme.rxLine)
                .lineLimit(1)
            Text("↑ \(NexusByteFormat.bytes(conn.uploadBytes))")
                .font(.caption.weight(.medium).monospacedDigit())
                .foregroundStyle(theme.txLine)
                .lineLimit(1)
        }
    }
}

private struct ConnectionRowCloseButton: View {
    let onClose: () -> Void
    @Environment(\.nexusTheme) private var theme
    #if os(macOS)
    @State private var isHovered = false
    #endif

    private var hovered: Bool {
        #if os(macOS)
        return isHovered
        #else
        return false
        #endif
    }

    var body: some View {
        Button(role: .destructive, action: onClose) {
            Image(systemName: "xmark")
                .font(.caption2.weight(.bold))
                .foregroundStyle(hovered ? theme.danger : theme.secondaryInk)
                #if os(iOS)
                .frame(width: 32, height: 32)
                .background(theme.insetSurface, in: Circle())
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #else
                .frame(width: 26, height: 26)
                .background(
                    hovered ? theme.danger.opacity(theme.pillFillOpacity) : theme.insetSurface,
                    in: Circle()
                )
                .contentShape(Circle())
                #endif
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { isHovered = $0 }
        #endif
        .nexusTooltip("断开连接")
        .accessibilityLabel("断开连接")
    }
}
#endif
