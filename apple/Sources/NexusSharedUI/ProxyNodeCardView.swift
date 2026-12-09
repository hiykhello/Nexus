#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Standby offline projection from Workspace v2 SQLite `groups` + `outbounds` into `OutboundGroupSnapshot`s.
public enum StandbyGroupsProjection {
    public static func build(from workspace: WorkspaceDocument) -> [OutboundGroupSnapshot] {
        let outboundsById = Dictionary(uniqueKeysWithValues: workspace.outbounds.map { ($0.id, $0) })
        let groupsById = Dictionary(uniqueKeysWithValues: workspace.groups.map { ($0.id, $0) })
        return workspace.groups.map { grp in
            var seen: Set<String> = []
            var members: [OutboundMemberSnapshot] = []
            for ref in grp.staticMembers {
                if let ob = outboundsById[ref], seen.insert(ob.tag).inserted {
                    members.append(OutboundMemberSnapshot(name: ob.tag, displayName: ob.displayName, state: "idle"))
                } else if let subGrp = groupsById[ref], seen.insert(subGrp.tag).inserted {
                    members.append(OutboundMemberSnapshot(name: subGrp.tag, displayName: subGrp.displayName, state: "idle"))
                } else if (ref == "direct" || ref == "block") && seen.insert(ref).inserted {
                    members.append(OutboundMemberSnapshot(name: ref, displayName: ref == "direct" ? "直连" : "拦截", state: "idle"))
                }
            }
            for filter in grp.filters {
                let scoped = workspace.outbounds.filter {
                    filter.subscriptionId == "*" || filter.subscriptionId.isEmpty || $0.subscriptionId == filter.subscriptionId
                }
                let matched = WorkspaceSubscriptionHelpers.filterOutboundsByRegex(
                    scoped,
                    includeRegex: filter.includeRegex,
                    excludeRegex: filter.excludeRegex
                )
                for ob in matched where seen.insert(ob.tag).inserted {
                    members.append(OutboundMemberSnapshot(name: ob.tag, displayName: ob.displayName, state: "idle"))
                }
            }
            let selectedTag: String
            let selectedTitle: String?
            if let ob = outboundsById[grp.selectedTarget] {
                selectedTag = ob.tag
                selectedTitle = ob.displayName
            } else if let subGrp = groupsById[grp.selectedTarget] {
                selectedTag = subGrp.tag
                selectedTitle = subGrp.displayName
            } else {
                selectedTag = grp.selectedTarget
                selectedTitle = grp.selectedTarget.isEmpty ? nil : workspace.targetDisplayName(for: grp.selectedTarget)
            }
            return OutboundGroupSnapshot(
                tag: grp.tag,
                displayName: grp.displayName,
                mode: grp.mode,
                active: selectedTag,
                selectedDisplayName: selectedTitle,
                manualOverride: false,
                members: members
            )
        }
    }
}

/// Border-first `ProxyNodeCard` (`12pt` continuous tile):
/// - Clean `cardSurface` tile with crisp hairline border
/// - Selected state: subtle 3pt left `accentFill` stripe + soft tint fill + refined accent border + `checkmark.circle.fill`
/// - Nexus 4-tier latency color discipline with monospaced digits and zero half-width background bars
public struct ProxyNodeCard: View {
    public let member: OutboundMemberSnapshot
    public let isActive: Bool
    public let canSelect: Bool
    public let isProbing: Bool
    public let subtitle: String
    public let onSelect: () -> Void
    public let onProbe: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        member: OutboundMemberSnapshot,
        isActive: Bool,
        canSelect: Bool,
        isProbing: Bool = false,
        subtitle: String = "",
        onSelect: @escaping () -> Void,
        onProbe: (() -> Void)? = nil
    ) {
        self.member = member
        self.isActive = isActive
        self.canSelect = canSelect
        self.isProbing = isProbing
        self.subtitle = subtitle
        self.onSelect = onSelect
        self.onProbe = onProbe
    }

    private var effectiveState: String {
        member.breakerOpen ? "error" : member.state
    }

    private var displayLatency: Int64? {
        member.breakerOpen ? nil : GroupLatencySummary.effectiveLatency(member)
    }

    private var latencyText: String {
        if let ms = displayLatency, ms >= 0 { return "\(ms) ms" }
        switch effectiveState.lowercased() {
        case "down", "failed", "error", "timeout", "unreachable":
            return "超时"
        default:
            return "—"
        }
    }

    private var resolvedSubtitle: String {
        if !subtitle.isEmpty { return subtitle }
        if let proto = member.protocolName?.trimmingCharacters(in: .whitespacesAndNewlines), !proto.isEmpty {
            return proto.uppercased()
        }
        return canSelect ? "" : "自动"
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let increased = contrast == .increased
        let rttTint = theme.rttColor(latencyMs: displayLatency, state: effectiveState)
        let memberTitle = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
        let borderColor: Color = isActive
            ? theme.accentFill
            : (increased ? theme.strongBorder : theme.hairlineBorder)
        let borderWidth: CGFloat = increased ? 1.5 : (isActive ? 1.0 : 0.75)

        Button {
            if canSelect && !isActive {
                onSelect()
            }
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 6) {
                    Text(memberTitle)
                        .font(.subheadline.weight(isActive ? .bold : .semibold))
                        .foregroundStyle(isActive ? theme.accentText : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .nexusTooltip(memberTitle)

                    if member.breakerOpen {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .font(.caption2)
                            .foregroundStyle(theme.danger)
                            .nexusTooltip("熔断")
                            .accessibilityLabel("熔断")
                    }

                    Spacer(minLength: 4)

                    if isActive {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(theme.accentText)
                            .accessibilityLabel("已选")
                    }
                }

                HStack(alignment: .center, spacing: 6) {
                    if onProbe != nil {
                        Color.clear
                            #if os(iOS)
                            .frame(width: 34, height: 20)
                            #else
                            .frame(width: 24, height: 18)
                            #endif
                            .accessibilityHidden(true)
                    }

                    if !resolvedSubtitle.isEmpty {
                        Text(resolvedSubtitle)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(theme.secondaryInk)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }

                    Spacer(minLength: 4)

                    if let ms = displayLatency, ms >= 0 {
                        LatencySignalBarsView(latencyMs: ms, tint: rttTint, track: theme.hairlineBorder)
                    }

                    Text(latencyText)
                        .font(.caption.weight(.bold).monospacedDigit())
                        .foregroundStyle(rttTint)
                        .lineLimit(1)
                        .layoutPriority(1)
                }
            }
            .padding(.leading, 14)
            .padding(.trailing, 13)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 74, alignment: .leading)
            .background(
                ZStack {
                    shape.fill(theme.cardSurface)
                    if isActive {
                        shape.fill(theme.accentFill.opacity(theme.isDark ? 0.14 : 0.08))
                    }
                }
            )
            .overlay(alignment: .leading) {
                if isActive {
                    RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                        .fill(theme.accentFill)
                        .frame(width: 3)
                        .padding(.vertical, 10)
                        .padding(.leading, 4)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .clipShape(shape)
            .overlay(shape.strokeBorder(borderColor, lineWidth: borderWidth))
            .contentShape(shape)
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.proxyCard))
        .overlay(alignment: .bottomLeading) {
            if let onProbe {
                ProxyCardProbeButton(
                    isProbing: isProbing,
                    onProbe: onProbe
                )
                #if os(iOS)
                .padding(.leading, 2)
                .padding(.bottom, 0)
                #else
                .padding(.leading, 10)
                .padding(.bottom, 6)
                #endif
            }
        }
        .contextMenu {
            if canSelect && !isActive {
                Button {
                    onSelect()
                } label: {
                    Label("切换至此出站", systemImage: "checkmark.circle")
                }
            }
            if let onProbe {
                Button {
                    onProbe()
                } label: {
                    Label("单出站测速", systemImage: "bolt.horizontal")
                }
                .disabled(isProbing)
            }
        }
        .accessibilityAddTraits(isActive ? .isSelected : [])
        .accessibilityLabel(
            resolvedSubtitle.isEmpty
                ? "\(memberTitle)，延迟 \(latencyText)"
                : "\(memberTitle)，\(resolvedSubtitle)，延迟 \(latencyText)"
        )
    }
}

private struct LatencySignalBarsView: View {
    let latencyMs: Int64
    let tint: Color
    let track: Color

    private var activeBars: Int {
        if latencyMs < 80 { return 4 }
        if latencyMs < 180 { return 3 }
        if latencyMs < 350 { return 2 }
        return 1
    }

    var body: some View {
        HStack(alignment: .bottom, spacing: 1.5) {
            ForEach(1...4, id: \.self) { idx in
                RoundedRectangle(cornerRadius: 1, style: .continuous)
                    .fill(idx <= activeBars ? tint : track)
                    .frame(width: 2.5, height: CGFloat(idx) * 2.5 + 1.5)
            }
        }
        .frame(height: 11.5, alignment: .bottom)
        .accessibilityHidden(true)
    }
}

private struct ProxyCardProbeButton: View {
    let isProbing: Bool
    let onProbe: () -> Void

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
        Button(action: onProbe) {
            Group {
                if isProbing {
                    DeferredSpinnerView(isActive: isProbing)
                } else {
                    Image(systemName: "bolt.horizontal")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(hovered ? theme.accentText : theme.secondaryInk)
                }
            }
            #if os(iOS)
            .frame(minWidth: 44, minHeight: 44)
            #else
            .frame(width: 26, height: 22)
            #endif
            .background(
                hovered ? theme.insetSurface : Color.clear,
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(isProbing)
        #if os(macOS)
        .onHover { isHovered = $0 }
        #endif
        .nexusTooltip("单出站测速")
        .accessibilityLabel(isProbing ? "测速中" : "单出站测速")
    }
}
#endif
