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

/// Tactile single-node card rendered inside `ProxiesGroupsView` with relative latency meter.
internal struct ProxyNodeCard: View {
    let member: OutboundMemberSnapshot
    let isActive: Bool
    let canSelect: Bool
    let isProbing: Bool
    let relativeLatencyRatio: Double?
    let onSelect: () -> Void
    let onProbe: () -> Void
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var displayLatency: Int64? {
        GroupLatencySummary.effectiveLatency(member)
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        let increased = contrast == .increased
        let rttTint = theme.rttColor(latencyMs: displayLatency, state: member.state)
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 6) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(member.displayTitle)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .nexusTooltip(member.displayTitle)
                    HStack(spacing: 6) {
                        Text(NexusDisplayCopy.coreStateTitle(member.state))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if member.breakerOpen {
                            Label("暂不可用", systemImage: "exclamationmark.octagon.fill")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(theme.danger)
                        }
                    }
                }
                Spacer(minLength: 4)
                RttPillView(latencyMs: displayLatency, state: member.state)
            }

            HStack(spacing: 8) {
                Button(action: onSelect) {
                    Label(
                        isActive ? "已选" : (canSelect ? "切换" : "自动"),
                        systemImage: isActive ? "checkmark.circle.fill" : (canSelect ? "circle" : "lock.circle")
                    )
                    .font(.caption.weight(.medium))
                }
                .buttonStyle(.bordered)
                .disabled(isActive || !canSelect)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif

                Spacer()

                Button(action: onProbe) {
                    HStack(spacing: 4) {
                        if isProbing {
                            DeferredSpinnerView(isActive: isProbing)
                            Text("测速中")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Label("测速", systemImage: "speedometer")
                                .font(.caption)
                        }
                    }
                }
                .buttonStyle(.borderless)
                .disabled(isProbing)
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #endif
            }
        }
        .padding(12)
        .background(
            ZStack {
                shape.fill(isActive ? theme.signalEmeraldFill.opacity(0.08) : theme.cardSurface)
                RelativeLatencyMeterBackground(ratio: relativeLatencyRatio, tint: rttTint)
            }
        )
        .overlay(alignment: .leading) {
            if isActive {
                Rectangle()
                    .fill(theme.signalEmeraldFill)
                    .frame(width: 3)
                    .accessibilityHidden(true)
            }
        }
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                isActive ? theme.signalEmeraldFill.opacity(0.6) : (increased ? theme.strongBorder : theme.hairlineBorder),
                lineWidth: (isActive || increased) ? 1.5 : 1
            )
        )
    }
}
#endif
