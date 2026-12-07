#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Inline domain diagnostic card rendered inside `CommandPaletteView`, combining local ordered-rule
/// estimation, live DNS resolution with FakeIP pool hit badge, FakeIP flush, and 1-click rule creation.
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

    @Environment(\.nexusTheme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    domainHeaderTitle
                    Spacer(minLength: 4)
                    headerActions
                }
                VStack(alignment: .leading, spacing: 6) {
                    domainHeaderTitle
                    HStack(spacing: 8) {
                        headerActions
                    }
                }
            }

            routeSummaryRow

            if !isRunning {
                Text("待机")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else if let err = liveDnsError, !err.isEmpty {
                Text("查询失败：\(err)")
                    .font(.caption2)
                    .foregroundStyle(theme.danger)
            } else if let resp = liveDnsResult {
                Divider()
                dnsResultRow(resp)
            }
        }
        .bentoCard(padding: 10, cornerRadius: 12)
    }

    private var domainHeaderTitle: some View {
        HStack(spacing: 8) {
            Image(systemName: "point.topleft.down.curvedto.point.bottomright.up")
                .foregroundStyle(theme.accentText)
                .accessibilityHidden(true)
            Text(explanation.domain)
                .font(.subheadline.weight(.semibold).monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
            Text(explanation.estimateNote)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    @ViewBuilder
    private var headerActions: some View {
        DeferredSpinnerView(isActive: isQueryingDns)
        if let onCreateRule {
            Button("创建规则") {
                onCreateRule(explanation.domain)
            }
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .controlSize(.small)
            #endif
        }
        Button("DNS 查询", action: onProbeDns)
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .controlSize(.small)
            #endif
            .disabled(!isRunning || isQueryingDns)
    }

    private var routeSummaryRow: some View {
        let ruleLabel = explanation.matchedRuleIndex.map {
            "#\($0) · \(explanation.matchedRuleSummary)"
        } ?? explanation.matchedRuleSummary
        let targetLabel = resolvedTargetDisplayTitle(for: explanation.targetTag)
        let resolvedLabel = NexusDisplayCopy.outboundTargetDisplayTitle(explanation.resolvedOutbound, fallbackTag: explanation.targetTag)
        let targetSummary = targetLabel.caseInsensitiveCompare(resolvedLabel) == .orderedSame
            ? resolvedLabel
            : "\(targetLabel) → \(resolvedLabel)"

        return HStack(spacing: 6) {
            Text(ruleLabel)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Image(systemName: "arrow.right")
                .font(.caption2)
                .foregroundStyle(theme.signalEmerald)
                .accessibilityHidden(true)
            Text(targetSummary)
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.signalEmerald)
                .lineLimit(1)
                .truncationMode(.middle)
            if let rtt = explanation.activeLatencyMs {
                Text("\(rtt) ms")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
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

        return HStack(spacing: 8) {
            Text(resp.rcodeName.isEmpty ? "RCODE \(resp.rcode)" : resp.rcodeName)
                .font(.caption2.weight(.semibold).monospacedDigit())
                .foregroundStyle(resp.rcode == 0 ? theme.signalEmerald : theme.warning)
            if isFakeIp {
                Text("FakeIP")
                    .font(.caption2.weight(.semibold).monospaced())
                    .foregroundStyle(theme.accentText)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
            }
            Text(ansText.isEmpty ? "无记录" : ansText)
                .font(.caption.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 4)
            Text("TTL \(resp.ttl)s · \(resp.elapsedMs) ms")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            Button("刷新 FakeIP", action: onFlushFakeIp)
                .buttonStyle(.borderless)
                .font(.caption2.weight(.medium))
                #if os(iOS)
                .frame(minHeight: 44)
                .contentShape(Rectangle())
                #endif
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
        if lower.hasPrefix("ob_") { return "节点" }
        return NexusDisplayCopy.outboundTargetDisplayTitle(trimmed)
    }
}
#endif
