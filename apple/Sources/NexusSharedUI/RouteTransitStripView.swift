#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Bento 1-line clickable breadcrumb strip (`TUN › 规则 › ● HK-01 42 ms › 18 连接`)
/// rendered inside a `22pt` continuous Bento bar with tonal capsule chips.
public struct RouteTransitStripView: View {
    public let isRunning: Bool
    public let inboundLabel: String
    public let inboundDetail: String
    public let outboundMode: String
    public let activeSchemeName: String
    public let rulesCount: Int
    public let fakeIpEnabled: Bool
    public let primaryGroup: OutboundGroupSnapshot?
    public let activeRttMs: Int64?
    public let rxRateBytesPerSec: Double
    public let txRateBytesPerSec: Double
    public let activeSessions: UInt64
    public let onTapInbound: () -> Void
    public let onTapRouting: () -> Void
    public let onTapProxies: () -> Void
    public let onSelectMember: (String, String) -> Void
    public let onProbeGroup: (String) -> Void
    public let onTapTraffic: () -> Void

    @Environment(\.nexusTheme) private var theme
    #if os(macOS)
    @State private var isExitHovered = false
    #endif

    public init(
        isRunning: Bool,
        inboundLabel: String,
        inboundDetail: String,
        outboundMode: String,
        activeSchemeName: String = "",
        rulesCount: Int,
        fakeIpEnabled: Bool,
        primaryGroup: OutboundGroupSnapshot?,
        activeRttMs: Int64?,
        rxRateBytesPerSec: Double,
        txRateBytesPerSec: Double,
        activeSessions: UInt64,
        onTapInbound: @escaping () -> Void,
        onTapRouting: @escaping () -> Void,
        onTapProxies: @escaping () -> Void,
        onSelectMember: @escaping (String, String) -> Void,
        onProbeGroup: @escaping (String) -> Void,
        onTapTraffic: @escaping () -> Void
    ) {
        self.isRunning = isRunning
        self.inboundLabel = inboundLabel
        self.inboundDetail = inboundDetail
        self.outboundMode = outboundMode
        self.activeSchemeName = activeSchemeName
        self.rulesCount = rulesCount
        self.fakeIpEnabled = fakeIpEnabled
        self.primaryGroup = primaryGroup
        self.activeRttMs = activeRttMs
        self.rxRateBytesPerSec = rxRateBytesPerSec
        self.txRateBytesPerSec = txRateBytesPerSec
        self.activeSessions = activeSessions
        self.onTapInbound = onTapInbound
        self.onTapRouting = onTapRouting
        self.onTapProxies = onTapProxies
        self.onSelectMember = onSelectMember
        self.onProbeGroup = onProbeGroup
        self.onTapTraffic = onTapTraffic
    }

    public var body: some View {
        ViewThatFits(in: .horizontal) {
            breadcrumbRow
                .frame(maxWidth: .infinity, alignment: .leading)
            ScrollView(.horizontal) {
                breadcrumbRow
            }
            .scrollIndicators(.hidden)
        }
        .bentoCard(padding: 8, cornerRadius: NexusCornerRadius.modeBar)
    }

    private var breadcrumbRow: some View {
        HStack(spacing: 6) {
            inboundChip
            stageConnector
            routingChip
            stageConnector
            exitChip
            stageConnector
            sessionsChip
        }
    }

    private var stageConnector: some View {
        Image(systemName: "chevron.right")
            .font(.caption2.weight(.bold))
            .imageScale(.small)
            .foregroundStyle(isRunning ? theme.signalEmerald : theme.hairlineBorder)
            .accessibilityHidden(true)
    }

    private var inboundChip: some View {
        Button(action: onTapInbound) {
            HStack(spacing: 5) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.caption2.weight(.semibold))
                    .imageScale(.small)
                    .foregroundStyle(isRunning ? theme.accentText : theme.secondaryInk)
                    .accessibilityHidden(true)
                Text(inboundLabel)
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(theme.wellSurface, in: Capsule())
        }
        .buttonStyle(NexusPillButtonStyle())
        .nexusTooltip(inboundDetail.isEmpty ? inboundLabel : "\(inboundLabel) · \(inboundDetail)")
    }

    private var routingChip: some View {
        let modeText = NexusDisplayCopy.outboundModeTitle(outboundMode)
        let rawTips: [String?] = [
            (outboundMode == "rule" && !activeSchemeName.isEmpty) ? "\(modeText) · \(activeSchemeName)" : modeText,
            "\(rulesCount) 规则",
            fakeIpEnabled ? "FakeIP" : nil,
        ]
        let tipParts = rawTips.compactMap { $0 }
        return Button(action: onTapRouting) {
            Text(modeText)
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.accentText)
                .lineLimit(1)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
        }
        .buttonStyle(NexusPillButtonStyle())
        .nexusTooltip(tipParts.joined(separator: " · "))
    }

    @ViewBuilder
    private var exitChip: some View {
        if let group = primaryGroup {
            let groupTitle = NexusDisplayCopy.groupDisplayTitle(group)
            let activeName = group.activeDisplayTitle.isEmpty
                ? "—"
                : NexusDisplayCopy.outboundTargetDisplayTitle(group.activeDisplayTitle, fallbackTag: group.active)
            let rttText = activeRttMs.map { "\($0) ms" }
            let rttColor = theme.rttColor(latencyMs: activeRttMs, state: isRunning ? "up" : "idle")
            Menu {
                if group.supportsManualSelection {
                    ForEach(group.members) { member in
                        let memberTitle = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
                        Button {
                            onSelectMember(group.tag, member.name)
                        } label: {
                            if member.name == group.active {
                                Label(memberTitle, systemImage: "checkmark")
                            } else {
                                let rtt = GroupLatencySummary.effectiveLatency(member)
                                Text(rtt.map { "\(memberTitle) (\($0) ms)" } ?? memberTitle)
                            }
                        }
                    }
                    Divider()
                }
                Button("测速") { onProbeGroup(group.tag) }
                Button("策略组", action: onTapProxies)
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(isRunning ? theme.signalEmerald : theme.secondaryInk)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                    Text(activeName)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let rttText {
                        Text(rttText)
                            .font(.caption2.weight(.bold).monospacedDigit())
                            .foregroundStyle(rttColor)
                            .lineLimit(1)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    isExitMenuHighlighted ? theme.hoverSurface : theme.wellSurface,
                    in: Capsule()
                )
                #if os(iOS)
                .frame(minHeight: 44)
                .contentShape(Rectangle())
                #endif
            }
            .buttonStyle(.plain)
            #if os(macOS)
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .onHover { isExitHovered = $0 }
            #elseif os(iOS)
            .sensoryFeedback(.selection, trigger: group.active)
            #endif
            .nexusTooltip(rttText.map { "\(groupTitle) → \(activeName) (\($0))" } ?? "\(groupTitle) → \(activeName)")
        } else {
            Button(action: onTapProxies) {
                HStack(spacing: 5) {
                    Circle()
                        .fill(theme.secondaryInk)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                    Text(isRunning ? "默认" : "—")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(theme.wellSurface, in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
        }
    }

    private var isExitMenuHighlighted: Bool {
        #if os(macOS)
        return isExitHovered
        #else
        return false
        #endif
    }

    private var sessionsChip: some View {
        Button(action: onTapTraffic) {
            Text("\(activeSessions) 连接")
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(theme.wellSurface, in: Capsule())
        }
        .buttonStyle(NexusPillButtonStyle())
        .accessibilityLabel("\(activeSessions) 连接")
    }
}

/// Compact 1-line FlClash capsule transit summary (`:7890 › 规则 › HK-01 38 ms`).
public struct MiniTransitStrip: View {
    public let isRunning: Bool
    public let inboundLabel: String
    public let outboundMode: String
    public let activeExit: String
    public let activeRttMs: Int64?
    @Environment(\.nexusTheme) private var theme

    public init(
        isRunning: Bool,
        inboundLabel: String,
        outboundMode: String,
        activeExit: String,
        activeRttMs: Int64?
    ) {
        self.isRunning = isRunning
        self.inboundLabel = inboundLabel
        self.outboundMode = outboundMode
        self.activeExit = activeExit
        self.activeRttMs = activeRttMs
    }

    public var body: some View {
        let modeTitle = NexusDisplayCopy.outboundModeTitle(outboundMode)
        let exitTitle = NexusDisplayCopy.outboundTargetDisplayTitle(activeExit)
        let rttLabel = activeRttMs.map { "\($0) ms" }
        let rttTint = theme.rttColor(latencyMs: activeRttMs, state: isRunning ? "up" : "idle")
        let fullSummary = rttLabel.map { "\(inboundLabel) › \(modeTitle) › \(exitTitle) (\($0))" }
            ?? "\(inboundLabel) › \(modeTitle) › \(exitTitle)"
        HStack(spacing: 5) {
            Circle()
                .fill(isRunning ? theme.signalEmerald : theme.secondaryInk)
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Text(inboundLabel)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
            Image(systemName: "chevron.right")
                .font(.caption2.weight(.bold))
                .imageScale(.small)
                .foregroundStyle(isRunning ? theme.signalEmerald : theme.secondaryInk)
                .accessibilityHidden(true)
            Text(modeTitle)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(theme.accentText)
                .lineLimit(1)
            Image(systemName: "chevron.right")
                .font(.caption2.weight(.bold))
                .imageScale(.small)
                .foregroundStyle(isRunning ? theme.signalEmerald : theme.secondaryInk)
                .accessibilityHidden(true)
            Text(exitTitle)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
            if let rttLabel {
                Spacer(minLength: 4)
                Text(rttLabel)
                    .font(.caption2.weight(.bold).monospacedDigit())
                    .foregroundStyle(rttTint)
                    .lineLimit(1)
            } else {
                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7)
        .background(theme.wellSurface, in: Capsule())
        .nexusTooltip(fullSummary)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(fullSummary)
    }
}
#endif
