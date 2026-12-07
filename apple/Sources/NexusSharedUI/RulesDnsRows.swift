#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

internal struct DnsResponseSummarySection: View {
    let response: DnsQueryResponse
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .caption2) private var recordTypeColWidth: CGFloat = 48

    private var rcodeTint: Color {
        response.rcode == 0 ? theme.signalEmerald : (response.rcode == 3 ? theme.warning : theme.danger)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(response.rcodeName.isEmpty ? "RCODE \(response.rcode)" : response.rcodeName)
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(rcodeTint)
                Text("\(response.name) · \(response.type)")
                    .font(.caption.weight(.semibold).monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Text("TTL \(response.ttl)s · \(response.elapsedMs) ms")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if response.answers.isEmpty {
                Text(response.state == "pending" ? "查询中…" : "无记录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(response.answers) { ans in
                    HStack(spacing: 8) {
                        Text(ans.type)
                            .font(.caption2.weight(.semibold).monospaced())
                            .foregroundStyle(theme.rxLine)
                            .frame(minWidth: recordTypeColWidth, alignment: .leading)
                        Text(ans.data)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Spacer(minLength: 4)
                        Text("\(ans.ttl)s")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

internal struct RuleRowView: View {
    let rule: RuleMetric
    let isMatched: Bool
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .caption) private var indexColWidth: CGFloat = 40
    @ScaledMetric(relativeTo: .caption) private var typeColWidth: CGFloat = 104

    private var targetTint: Color {
        switch rule.target.lowercased() {
        case "direct": return theme.signalEmerald
        case "block", "reject": return theme.danger
        default: return theme.accentText
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 1)
                .fill(isMatched ? theme.accentFill : Color.clear)
                .frame(width: 2, height: 16)
                .accessibilityHidden(true)
            Text("#\(rule.index)")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(minWidth: indexColWidth, alignment: .trailing)
            Text(rule.type)
                .font(.caption.weight(.medium).monospaced())
                .frame(minWidth: typeColWidth, alignment: .leading)
                .lineLimit(1)
            Text(rule.summary)
                .font(.caption.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 6)
            Text(NexusDisplayCopy.outboundTargetDisplayTitle(rule.targetDisplayTitle, fallbackTag: rule.target))
                .font(.caption.weight(.semibold))
                .foregroundStyle(targetTint)
                .lineLimit(1)
        }
        .accessibilityElement(children: .combine)
    }
}

internal struct RuleListRow: View {
    let rule: RuleMetric
    let isMatched: Bool
    let queryableDomain: String?
    let onQueryDomain: (String) -> Void

    var body: some View {
        if let domain = queryableDomain {
            Button {
                onQueryDomain(domain)
            } label: {
                RuleRowView(rule: rule, isMatched: isMatched)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #endif
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("点击查询域名 \(domain)")
        } else {
            RuleRowView(rule: rule, isMatched: isMatched)
        }
    }
}
#endif
