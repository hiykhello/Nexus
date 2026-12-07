#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Row 3 `QuickNodesCard` (`26pt` continuous Bento card):
/// hosts a 2-column (iPhone) / 3-column (macOS & regular iPad) / 1-column (Accessibility Dynamic Type)
/// `ProxyNodeCard` grid on `wellSurface`, with group selector pills (normalizing canonical `proxy` -> `默认`)
/// and quiet tonal capsule actions (`导入`, `测速`, `全部`).
public struct QuickNodesCard: View {
    public let groups: [OutboundGroupSnapshot]
    public let isRunning: Bool
    public let compact: Bool
    public let onSelectMember: (String, String) -> Void
    public let onProbeGroup: (String) -> Void
    public let onImportShareLink: (String) -> Void
    public let onOpenProxies: () -> Void

    @State private var selectedGroupTag: String = ""
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    public init(
        groups: [OutboundGroupSnapshot],
        isRunning: Bool,
        compact: Bool = false,
        onSelectMember: @escaping (String, String) -> Void,
        onProbeGroup: @escaping (String) -> Void,
        onImportShareLink: @escaping (String) -> Void,
        onOpenProxies: @escaping () -> Void
    ) {
        self.groups = groups
        self.isRunning = isRunning
        self.compact = compact
        self.onSelectMember = onSelectMember
        self.onProbeGroup = onProbeGroup
        self.onImportShareLink = onImportShareLink
        self.onOpenProxies = onOpenProxies
    }

    private var activeGroup: OutboundGroupSnapshot? {
        if let matched = groups.first(where: { $0.tag == selectedGroupTag }) {
            return matched
        }
        return groups.first(where: { $0.tag == WorkspaceDocument.canonicalProxyGroupTag }) ?? groups.first
    }

    private var maxVisibleNodes: Int {
        compact ? 6 : 9
    }

    private var gridColumns: [GridItem] {
        if dynamicTypeSize.isAccessibilitySize {
            return [GridItem(.flexible(), spacing: 10)]
        }
        let count = compact ? 2 : 3
        let spacing: CGFloat = compact ? 10 : 12
        return Array(repeating: GridItem(.flexible(), spacing: spacing), count: count)
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased
        let currentGroup = activeGroup
        let visibleMembers = Array((currentGroup?.members ?? []).prefix(maxVisibleNodes))

        VStack(alignment: .leading, spacing: 14) {
            headerSection(currentGroup: currentGroup)

            if let group = currentGroup, !visibleMembers.isEmpty {
                LazyVGrid(columns: gridColumns, spacing: compact ? 10 : 12) {
                    ForEach(visibleMembers) { member in
                        ProxyNodeCard(
                            member: member,
                            isActive: member.name == group.active,
                            canSelect: group.supportsManualSelection,
                            isProbing: false,
                            nestedInBento: true,
                            subtitle: group.manualOverride && member.name == group.active ? "手动" : "",
                            onSelect: { onSelectMember(group.tag, member.name) },
                            onProbe: nil
                        )
                    }
                }
            } else {
                emptyNodesPlaceholder
            }
        }
        .padding(compact ? 16 : 20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
        .onChange(of: groups.map(\.tag)) { _, tags in
            if !tags.contains(selectedGroupTag) {
                selectedGroupTag = groups.first(where: { $0.tag == WorkspaceDocument.canonicalProxyGroupTag })?.tag
                    ?? tags.first
                    ?? ""
            }
        }
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: currentGroup?.active ?? "")
        #endif
    }

    @ViewBuilder
    private func headerSection(currentGroup: OutboundGroupSnapshot?) -> some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 10) {
                headerTitleOrGroupTabs(currentGroup: currentGroup)
                headerActionButtons(currentGroup: currentGroup)
            }
        } else {
            HStack(alignment: .center, spacing: 10) {
                headerTitleOrGroupTabs(currentGroup: currentGroup)
                Spacer(minLength: 8)
                headerActionButtons(currentGroup: currentGroup)
            }
        }
    }

    @ViewBuilder
    private func headerTitleOrGroupTabs(currentGroup: OutboundGroupSnapshot?) -> some View {
        if groups.count > 1 {
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    ForEach(groups) { group in
                        let isSelected = currentGroup?.tag == group.tag
                        let title = NexusDisplayCopy.groupDisplayTitle(group)
                        Button {
                            selectedGroupTag = group.tag
                        } label: {
                            Text(title)
                                .font(.caption.weight(isSelected ? .bold : .semibold))
                                .foregroundStyle(isSelected ? theme.accentFillInk : theme.secondaryInk)
                                .lineLimit(1)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
                                .background(
                                    isSelected ? theme.accentFill : theme.wellSurface,
                                    in: Capsule()
                                )
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityAddTraits(isSelected ? .isSelected : [])
                    }
                }
            }
            .scrollIndicators(.hidden)
        } else {
            Text("节点")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Color.primary)
                .lineLimit(1)
        }
    }

    private func headerActionButtons(currentGroup: OutboundGroupSnapshot?) -> some View {
        HStack(spacing: 6) {
            QuickCardActionPill(
                title: "导入",
                systemImage: "square.and.arrow.down",
                accent: false,
                onTap: {
                    if let clip = NexusByteFormat.readClipboardString(), !clip.isEmpty {
                        onImportShareLink(clip)
                    } else {
                        onOpenProxies()
                    }
                }
            )

            if isRunning, let group = currentGroup {
                QuickCardActionPill(
                    title: "测速",
                    systemImage: "bolt.horizontal",
                    accent: false,
                    onTap: { onProbeGroup(group.tag) }
                )
            }

            QuickCardActionPill(
                title: "全部",
                systemImage: nil,
                accent: true,
                onTap: onOpenProxies
            )
        }
    }

    private var emptyNodesPlaceholder: some View {
        VStack(spacing: 10) {
            Text("暂无节点")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(theme.secondaryInk)

            HStack(spacing: 10) {
                Button {
                    if let clip = NexusByteFormat.readClipboardString(), !clip.isEmpty {
                        onImportShareLink(clip)
                    } else {
                        onOpenProxies()
                    }
                } label: {
                    Label("导入节点", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(NexusProminentButtonStyle())

                Button("管理代理", action: onOpenProxies)
                    .buttonStyle(.bordered)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #endif
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 18)
    }
}

private struct QuickCardActionPill: View {
    let title: String
    let systemImage: String?
    let accent: Bool
    let onTap: @MainActor () -> Void

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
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
        let fg: Color = accent
            ? theme.accentText
            : (hovered ? Color.primary : theme.secondaryInk)
        let bg: Color = hovered ? theme.insetSurface : theme.wellSurface

        Button(action: onTap) {
            HStack(spacing: 4) {
                if let systemImage, !dynamicTypeSize.isAccessibilitySize {
                    Image(systemName: systemImage)
                        .font(.caption2.weight(.semibold))
                        .accessibilityHidden(true)
                }
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(fg)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(bg, in: Capsule())
            #if os(iOS)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            #endif
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { isHovered = $0 }
        #endif
    }
}
#endif
