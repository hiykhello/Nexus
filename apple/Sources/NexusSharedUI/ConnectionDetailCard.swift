#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash `26pt` continuous-corner Bento detail card for a selected active connection,
/// featuring an `18pt` `wellSurface` metadata group, capsule badges, `2pt` dual-tone traffic
/// share micro-bar, and a calm concentric capsule rule selector (`直连` / `代理` / `拦截`).
public struct ConnectionDetailCard: View {
    public let detail: ActiveConnectionSnapshot
    public let maxTotalBytes: UInt64
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onQuickRule: ((String, String) -> Void)?
    public let onClose: (() -> Void)?
    public let onDismiss: (() -> Void)?

    @State private var selectedRuleChoice: QuickRuleChoice
    @State private var appliedRuleNotice: String?
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme

    private enum QuickRuleChoice: String, CaseIterable, Identifiable {
        case direct = "direct"
        case proxy = "grp_proxy"
        case block = "block"

        var id: String { rawValue }

        var title: String {
            switch self {
            case .direct: return "直连"
            case .proxy: return "代理"
            case .block: return "拦截"
            }
        }

        var systemImage: String {
            switch self {
            case .direct: return "arrow.up.right"
            case .proxy: return "network"
            case .block: return "hand.raised"
            }
        }

        static func initial(for detail: ActiveConnectionSnapshot) -> QuickRuleChoice {
            let lowerOut = detail.outbound.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let lowerPath = detail.path.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lowerOut == "direct" || lowerPath == "direct" { return .direct }
            if lowerOut == "block" || lowerOut == "reject" || lowerPath == "block" || lowerPath == "reject" {
                return .block
            }
            return .proxy
        }
    }

    public init(
        detail: ActiveConnectionSnapshot,
        maxTotalBytes: UInt64 = 1,
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onQuickRule: ((String, String) -> Void)? = nil,
        onClose: (() -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.detail = detail
        self.maxTotalBytes = max(1, maxTotalBytes)
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onQuickRule = onQuickRule
        self.onClose = onClose
        self.onDismiss = onDismiss
        self._selectedRuleChoice = State(initialValue: QuickRuleChoice.initial(for: detail))
    }

    private var outboundLabel: String {
        let title = detail.outboundDisplayTitle
        return NexusDisplayCopy.outboundTargetDisplayTitle(title.isEmpty ? detail.path : title, fallbackTag: detail.outbound)
    }

    private var targetLabel: String {
        detail.target.isEmpty ? ":\(detail.destinationPort)" : detail.target
    }

    private var normalizedRuleHost: String {
        DomainRouteExplainer.normalizeHost(detail.target)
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
        VStack(alignment: .leading, spacing: 14) {
            headerSection
            metadataWellGroup
            if !normalizedRuleHost.isEmpty {
                concentricRuleSelector
            }
            footerActions
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
        .onChange(of: detail.id) { _, _ in
            selectedRuleChoice = QuickRuleChoice.initial(for: detail)
            appliedRuleNotice = nil
        }
        .task(id: appliedRuleNotice) {
            guard appliedRuleNotice != nil else { return }
            try? await Task.sleep(for: .milliseconds(1800))
            guard !Task.isCancelled else { return }
            appliedRuleNotice = nil
        }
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
                Text("\(detail.durationMs) ms")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(theme.wellSurface, in: Capsule())
            }
        }
    }

    private var metadataWellGroup: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased
        let inbound = NexusDisplayCopy.connectionInboundLabel(inbound: detail.inbound, listener: detail.listener)
        let source = detail.source.isEmpty ? "—" : detail.source

        return VStack(alignment: .leading, spacing: 10) {
            metadataRow(label: "链路", value: "\(inbound) → \(outboundLabel)")
            hairlineSeparator
            metadataRow(label: "来源", value: source)
            hairlineSeparator
            metadataRow(label: "命中规则", value: routeSummary)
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

    private var concentricRuleSelector: some View {
        let increased = contrast == .increased
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("分流规则")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                Spacer(minLength: 4)
                if let notice = appliedRuleNotice {
                    Text(notice)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(theme.accentText)
                } else {
                    Text(normalizedRuleHost)
                        .font(.caption2.monospaced())
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            HStack(spacing: 4) {
                ForEach(QuickRuleChoice.allCases) { choice in
                    let isSelected = selectedRuleChoice == choice
                    let activeTint = ruleChoiceTint(choice)
                    Button {
                        selectedRuleChoice = choice
                        if let onQuickRule {
                            onQuickRule(normalizedRuleHost, choice.rawValue)
                            appliedRuleNotice = "已设为\(choice.title)"
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: choice.systemImage)
                                .font(.caption2.weight(.semibold))
                                .accessibilityHidden(true)
                            Text(choice.title)
                                .font(.caption.weight(isSelected ? .bold : .semibold))
                                .lineLimit(1)
                        }
                        .foregroundStyle(isSelected ? activeTint : theme.secondaryInk)
                        .frame(maxWidth: .infinity)
                        #if os(iOS)
                        .frame(minHeight: 40)
                        #else
                        .frame(minHeight: 32)
                        #endif
                        .background(
                            isSelected ? theme.cardSurface : Color.clear,
                            in: Capsule()
                        )
                        .overlay(
                            Capsule().strokeBorder(
                                isSelected ? (increased ? theme.strongBorder : theme.hairlineBorder) : Color.clear,
                                lineWidth: increased ? 1.5 : 0.75
                            )
                        )
                        .contentShape(Capsule())
                    }
                    .buttonStyle(NexusPillButtonStyle())
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isSelected)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                    .accessibilityLabel("设为\(choice.title)")
                }
            }
            .padding(4)
            .background(theme.wellSurface, in: Capsule())
        }
    }

    private func ruleChoiceTint(_ choice: QuickRuleChoice) -> Color {
        switch choice {
        case .direct: return theme.signalEmerald
        case .proxy: return theme.accentText
        case .block: return theme.danger
        }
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
