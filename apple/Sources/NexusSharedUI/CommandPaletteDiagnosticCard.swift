#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash `18pt` tonal inline domain diagnostic card rendered inside `CommandPaletteView`,
/// combining local ordered-rule estimation, live DNS resolution with FakeIP pool hit badge,
/// FakeIP flush, and 1-click rule creation using capsule pills.
internal struct CommandPaletteDiagnosticCard: View {
    let explanation: DomainRouteExplanation
    let groups: [OutboundGroupSnapshot]
    let isRunning: Bool
    let isQueryingDns: Bool
    let liveDnsResult: DnsQueryResponse?
    let liveDnsError: String?
    let fakeIpV4Pool: String
    let fakeIpV6Pool: String
    let onProbeDns: () -> Void
    let onFlushFakeIp: () -> Void
    let onCreateRule: ((String) -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var targetTint: Color {
        let lower = explanation.targetTag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "direct" { return theme.signalEmerald }
        if lower == "block" || lower == "reject" { return theme.danger }
        return theme.accentText
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased

        VStack(alignment: .leading, spacing: 10) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    domainHeaderTitle
                    Spacer(minLength: 4)
                    headerActions
                }
                VStack(alignment: .leading, spacing: 8) {
                    domainHeaderTitle
                    HStack(spacing: 8) { headerActions }
                }
            }

            routeSummaryRow

            if !isRunning {
                NexusCapsuleBadge("核心待机", tint: theme.secondaryInk, fill: theme.cardSurface)
            } else if let err = liveDnsError, !err.isEmpty {
                Label("查询失败：\(err)", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.danger)
            } else if let resp = liveDnsResult {
                Rectangle()
                    .fill(theme.hairlineBorder)
                    .frame(height: 0.75)
                dnsResultRow(resp)
            }
        }
        .padding(14)
        .background(theme.wellSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    private var domainHeaderTitle: some View {
        HStack(spacing: 8) {
            Image(systemName: "point.topleft.down.curvedto.point.bottomright.up")
                .font(.caption.weight(.bold))
                .foregroundStyle(theme.accentText)
                .frame(width: 26, height: 26)
                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Circle())
                .accessibilityHidden(true)

            Text(explanation.domain)
                .font(.subheadline.weight(.bold).monospaced())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)

            NexusCapsuleBadge(explanation.estimateNote, tint: theme.secondaryInk, fill: theme.cardSurface)
        }
    }

    @ViewBuilder
    private var headerActions: some View {
        DeferredSpinnerView(isActive: isQueryingDns)
        if let onCreateRule {
            Button {
                onCreateRule(explanation.domain)
            } label: {
                Label("创建规则", systemImage: "plus")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.accentText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
        }
        Button(action: onProbeDns) {
            Label("DNS 查询", systemImage: "magnifyingglass")
                .font(.caption2.weight(.semibold))
                .foregroundStyle((!isRunning || isQueryingDns) ? theme.secondaryInk : Color.primary)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(theme.cardSurface, in: Capsule())
        }
        .buttonStyle(NexusPillButtonStyle())
        .disabled(!isRunning || isQueryingDns)
    }

    private var routeSummaryRow: some View {
        let ruleLabel = explanation.matchedRuleIndex.map {
            "#\($0) · \(explanation.matchedRuleSummary)"
        } ?? explanation.matchedRuleSummary
        let targetLabel = resolvedTargetDisplayTitle(for: explanation.targetTag)
        let resolvedLabel = NexusDisplayCopy.outboundTargetDisplayTitle(
            explanation.resolvedOutbound,
            fallbackTag: explanation.targetTag
        )
        let targetSummary = targetLabel.caseInsensitiveCompare(resolvedLabel) == .orderedSame
            ? resolvedLabel
            : "\(targetLabel) → \(resolvedLabel)"

        return HStack(spacing: 6) {
            Text(ruleLabel)
                .font(.caption2.weight(.medium).monospaced())
                .foregroundStyle(theme.secondaryInk)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(theme.cardSurface, in: Capsule())
                .lineLimit(1)
                .truncationMode(.middle)

            Image(systemName: "arrow.right")
                .font(.caption2.weight(.bold))
                .foregroundStyle(targetTint)
                .accessibilityHidden(true)

            NexusCapsuleBadge(targetSummary, tint: targetTint, fill: targetTint.opacity(theme.pillFillOpacity))

            if let rtt = explanation.activeLatencyMs {
                let rttTint = theme.rttColor(latencyMs: rtt, state: "up")
                Text("\(rtt) ms")
                    .font(.caption2.weight(.bold).monospacedDigit())
                    .foregroundStyle(rttTint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3.5)
                    .background(rttTint.opacity(theme.pillFillOpacity), in: Capsule())
            }
        }
    }

    private func dnsResultRow(_ resp: DnsQueryResponse) -> some View {
        let isFakeIp = DomainRouteExplainer.containsFakeIpAnswer(
            in: resp.answers,
            v4Pool: fakeIpV4Pool,
            v6Pool: fakeIpV6Pool
        )
        let ansText = resp.answers.prefix(2).map(\.data).joined(separator: ", ")
        let rcodeTint = resp.rcode == 0 ? theme.signalEmerald : theme.warning

        return HStack(spacing: 8) {
            NexusCapsuleBadge(
                resp.rcodeName.isEmpty ? "RCODE \(resp.rcode)" : resp.rcodeName,
                tint: rcodeTint,
                fill: rcodeTint.opacity(theme.pillFillOpacity)
            )
            if isFakeIp {
                NexusCapsuleBadge("FakeIP", tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
            }
            Text(ansText.isEmpty ? "无记录" : ansText)
                .font(.caption.monospaced())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 4)
            Text("TTL \(resp.ttl)s · \(resp.elapsedMs) ms")
                .font(.caption2.weight(.medium).monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(theme.cardSurface, in: Capsule())
            Button(action: onFlushFakeIp) {
                Text("刷新 FakeIP")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.accentText)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
        }
    }

    private func resolvedTargetDisplayTitle(for tag: String) -> String {
        let trimmed = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower == "direct" { return "直连" }
        if lower == "block" || lower == "reject" { return "拦截" }
        if let grp = groups.first(where: { $0.tag.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            return NexusDisplayCopy.groupDisplayTitle(grp)
        }
        for grp in groups {
            if let member = grp.members.first(where: { $0.name.caseInsensitiveCompare(trimmed) == .orderedSame }) {
                return NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
            }
        }
        if lower == WorkspaceDocument.canonicalProxyGroupTag || lower == WorkspaceDocument.canonicalProxyGroupId {
            return "默认"
        }
        if lower.hasPrefix("grp_") { return "策略组" }
        if lower.hasPrefix("ob_") { return "出站" }
        return NexusDisplayCopy.outboundTargetDisplayTitle(trimmed)
    }
}
#endif
