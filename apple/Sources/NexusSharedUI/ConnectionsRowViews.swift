#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Semantic outbound pill shared between macOS `ConnectionsView` `Table` and iOS `ConnectionRowView`:
/// localizes `direct` → `直连` (Signal Emerald) and `block`/`reject` → `拦截` (Danger).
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
            Text("直连")
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.signalEmerald)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(theme.signalEmerald.opacity(theme.pillFillOpacity), in: Capsule())
                .lineLimit(1)
                .nexusTooltip("直连")
        case .block:
            Text("拦截")
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.danger)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
                .lineLimit(1)
                .nexusTooltip("拦截")
        case .proxy(let title):
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.primary)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(theme.wellSurface, in: Capsule())
                .lineLimit(1)
                .truncationMode(.middle)
                .nexusTooltip(title)
        }
    }
}

#if !os(macOS)
internal struct ConnectionRowView: View {
    let conn: ActiveConnectionSnapshot
    let maxTotalBytes: UInt64

    private var targetText: String {
        conn.target.isEmpty ? ":\(conn.destinationPort)" : conn.target
    }

    private var inboundText: String {
        NexusDisplayCopy.connectionInboundLabel(inbound: conn.inbound, listener: conn.listener)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        ConnectionOutboundCapsule(conn: conn)
                        Text(targetText)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Text("\(conn.protocolName.uppercased()) · \(inboundText) · \(conn.durationMs) ms\(conn.routeRule.isEmpty ? "" : " · \(conn.routeRule)")")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer(minLength: 6)
                VStack(alignment: .trailing, spacing: 2) {
                    Text("↓ \(NexusByteFormat.bytes(conn.downloadBytes))")
                        .font(.caption.monospacedDigit())
                    Text("↑ \(NexusByteFormat.bytes(conn.uploadBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            TrafficShareMicroBar(
                uploadBytes: conn.uploadBytes,
                downloadBytes: conn.downloadBytes,
                maxTotalBytes: maxTotalBytes
            )
        }
        .padding(.vertical, 2)
    }
}
#endif
#endif
