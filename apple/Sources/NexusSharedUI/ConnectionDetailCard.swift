#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Dismissible detail inspector card for a selected active connection, including
/// a `2pt` dual-tone traffic share micro-bar and 1-click domain diagnostic trigger.
public struct ConnectionDetailCard: View {
    public let detail: ActiveConnectionSnapshot
    public let maxTotalBytes: UInt64
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onDismiss: (() -> Void)?

    public init(
        detail: ActiveConnectionSnapshot,
        maxTotalBytes: UInt64 = 1,
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.detail = detail
        self.maxTotalBytes = max(1, maxTotalBytes)
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onDismiss = onDismiss
    }

    private var outboundLabel: String {
        let title = detail.outboundDisplayTitle
        return NexusDisplayCopy.outboundTargetDisplayTitle(title.isEmpty ? detail.path : title, fallbackTag: detail.outbound)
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
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("#\(detail.id)")
                    .font(.subheadline.weight(.semibold).monospacedDigit())
                Spacer()
                Text("\(detail.durationMs) ms")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                if let onDismiss {
                    Button(action: onDismiss) {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("关闭详情")
                }
            }
            TrafficShareMicroBar(
                uploadBytes: detail.uploadBytes,
                downloadBytes: detail.downloadBytes,
                maxTotalBytes: maxTotalBytes
            )
            Divider()
            VStack(alignment: .leading, spacing: 4) {
                Text("\(NexusDisplayCopy.connectionInboundLabel(inbound: detail.inbound, listener: detail.listener)) → \(outboundLabel)")
                Text("\(detail.source.isEmpty ? "—" : detail.source) → \(detail.target.isEmpty ? ":\(detail.destinationPort)" : detail.target)")
                Text("\(routeSummary) · ↓ \(NexusByteFormat.bytes(detail.downloadBytes)) · ↑ \(NexusByteFormat.bytes(detail.uploadBytes))")
                if let processSummary {
                    Text(processSummary)
                }
            }
            .font(.caption.monospaced())
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            if let onDiagnoseDomain, !detail.target.isEmpty {
                Button {
                    onDiagnoseDomain(detail.target)
                } label: {
                    Label("诊断", systemImage: "magnifyingglass")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
            }
        }
        .bentoCard(padding: 12)
    }
}
#endif
