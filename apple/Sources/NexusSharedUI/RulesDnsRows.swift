#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Bento DNS response summary rendering capsule RCODE/TTL pills and `16pt` tonal answer cards.
internal struct DnsResponseSummarySection: View {
    let response: DnsQueryResponse
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var rcodeTint: Color {
        response.rcode == 0 ? theme.signalEmerald : (response.rcode == 3 ? theme.warning : theme.danger)
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let increased = contrast == .increased

        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(response.rcodeName.isEmpty ? "RCODE \(response.rcode)" : response.rcodeName)
                    .font(.caption2.weight(.bold).monospacedDigit())
                    .foregroundStyle(rcodeTint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(rcodeTint.opacity(theme.pillFillOpacity), in: Capsule())

                Text("\(response.name) · \(response.type)")
                    .font(.caption.weight(.semibold).monospaced())
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 4)

                Text("TTL \(response.ttl)s · \(response.elapsedMs) ms")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(theme.wellSurface, in: Capsule())
            }

            if response.answers.isEmpty {
                Text(response.state == "pending" ? "查询中…" : "无记录")
                    .font(.caption)
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(theme.wellSurface, in: shape)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(response.answers) { ans in
                        HStack(spacing: 10) {
                            Text(ans.type)
                                .font(.caption2.weight(.bold).monospaced())
                                .foregroundStyle(theme.rxLine)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(theme.rxLine.opacity(theme.pillFillOpacity), in: Capsule())

                            Text(ans.data)
                                .font(.caption.monospaced())
                                .foregroundStyle(Color.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)

                            Spacer(minLength: 4)

                            Text("\(ans.ttl)s")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(theme.secondaryInk)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(theme.insetSurface, in: Capsule())
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(theme.wellSurface, in: shape)
                        .overlay(
                            shape.strokeBorder(
                                increased ? theme.strongBorder : Color.clear,
                                lineWidth: 1.5
                            )
                        )
                    }
                }
            }
        }
    }
}

/// FlClash `16pt` tonal rule card with capsule target badge and soft tonal matched highlight
/// (zero sharp left vertical bars).
internal struct RuleRowView: View {
    let rule: RuleMetric
    let isMatched: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var targetTint: Color {
        switch rule.target.lowercased() {
        case "direct": return theme.signalEmerald
        case "block", "reject": return theme.danger
        default: return theme.accentText
        }
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let increased = contrast == .increased
        let targetTitle = NexusDisplayCopy.outboundTargetDisplayTitle(rule.targetDisplayTitle, fallbackTag: rule.target)

        HStack(spacing: 10) {
            Text("#\(rule.index)")
                .font(.caption2.weight(.semibold).monospacedDigit())
                .foregroundStyle(isMatched ? theme.accentText : theme.secondaryInk)
                .frame(minWidth: 32, alignment: .trailing)

            Text(rule.type)
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.secondaryInk)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(theme.insetSurface, in: Capsule())
                .lineLimit(1)

            Text(rule.summary)
                .font(.caption.monospaced())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            Spacer(minLength: 6)

            if isMatched {
                Text("命中")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(theme.accentText)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
            }

            Text(targetTitle)
                .font(.caption2.weight(.bold))
                .foregroundStyle(targetTint)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(targetTint.opacity(theme.pillFillOpacity), in: Capsule())
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(
            ZStack {
                shape.fill(isMatched ? theme.cardSurface : theme.wellSurface)
                if isMatched {
                    shape.fill(theme.accentFill.opacity(theme.isDark ? 0.16 : 0.10))
                }
            }
        )
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                isMatched ? theme.accentFill : (increased ? theme.strongBorder : Color.clear),
                lineWidth: (isMatched || increased) ? 1.5 : 0.75
            )
        )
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
                    .contentShape(RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous))
            }
            .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.proxyCard))
            .accessibilityHint("点击查询域名 \(domain)")
        } else {
            RuleRowView(rule: rule, isMatched: isMatched)
        }
    }
}
#endif
