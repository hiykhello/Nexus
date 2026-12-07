#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Option item presented inside `VirtualizedTargetPickerSheet`.
public struct TargetPickerOption: Identifiable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let badge: String
    public let searchTokens: String

    public init(id: String, title: String, subtitle: String = "", badge: String = "", searchTokens: String = "") {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.badge = badge
        self.searchTokens = searchTokens
    }

    public static func allTargets(
        from workspace: WorkspaceDocument,
        includeBuiltins: Bool = true,
        includeGroups: Bool = true,
        includeOutbounds: Bool = true,
        excludingIds: Set<String> = []
    ) -> [TargetPickerOption] {
        var list: [TargetPickerOption] = []
        if includeBuiltins {
            if !excludingIds.contains("direct") {
                list.append(TargetPickerOption(id: "direct", title: "直连", badge: "内置", searchTokens: "direct"))
            }
            if !excludingIds.contains("block") {
                list.append(TargetPickerOption(id: "block", title: "拦截", badge: "内置", searchTokens: "block reject"))
            }
        }
        if includeGroups {
            for grp in workspace.groups where !excludingIds.contains(grp.id) {
                let modeTitle = NexusDisplayCopy.groupModeTitle(grp.mode)
                list.append(TargetPickerOption(
                    id: grp.id,
                    title: NexusDisplayCopy.groupDisplayTitle(tag: grp.tag, displayName: grp.displayName),
                    subtitle: modeTitle,
                    badge: "策略组",
                    searchTokens: "\(grp.id) \(grp.tag) \(grp.mode) \(modeTitle)"
                ))
            }
        }
        if includeOutbounds {
            for ob in workspace.outbounds where !excludingIds.contains(ob.id) {
                let endpoint = ob.node.server.isEmpty ? "" : "\(ob.node.protocolName.uppercased()) · \(ob.node.server):\(ob.node.port)"
                list.append(TargetPickerOption(
                    id: ob.id,
                    title: ob.displayName,
                    subtitle: endpoint,
                    badge: "节点",
                    searchTokens: "\(ob.id) \(ob.tag) \(ob.node.protocolName) \(ob.node.server)"
                ))
            }
        }
        return list
    }
}

/// FlClash Bento searchable virtualized `LazyVStack` modal picker for 500–2000+ targets
/// (`26pt` Bento container with `16pt` tonal option tiles and semantic capsule badges).
public struct VirtualizedTargetPickerSheet: View {
    public let title: String
    public let options: [TargetPickerOption]
    public let selectedIds: Set<String>
    public let allowsMultiple: Bool
    public let clearTitle: String?
    public let onConfirm: ([String]) -> Void
    public let onCancel: () -> Void

    @State private var searchText: String = ""
    @State private var draftSelection: [String]
    @FocusState private var isSearchFocused: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        title: String,
        options: [TargetPickerOption],
        selectedIds: [String],
        allowsMultiple: Bool = false,
        clearTitle: String? = nil,
        onConfirm: @escaping ([String]) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.title = title
        self.options = options
        self.selectedIds = Set(selectedIds)
        self.allowsMultiple = allowsMultiple
        self.clearTitle = clearTitle
        self.onConfirm = onConfirm
        self.onCancel = onCancel
        self._draftSelection = State(initialValue: selectedIds)
    }

    private var filteredOptions: [TargetPickerOption] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return options }
        return options.filter {
            $0.title.lowercased().contains(q)
                || $0.subtitle.lowercased().contains(q)
                || $0.badge.lowercased().contains(q)
                || $0.searchTokens.lowercased().contains(q)
        }
    }

    public var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                NexusBentoSearchField("搜索目标…", text: $searchText, accessibilityLabel: "搜索目标", focus: $isSearchFocused)

                if let clearTitle, !allowsMultiple {
                    clearOptionRow(clearTitle)
                }

                if filteredOptions.isEmpty {
                    ContentUnavailableView("无匹配项", systemImage: "magnifyingglass")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(filteredOptions) { opt in
                                optionRow(opt)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .bentoCard(padding: 16, cornerRadius: NexusCornerRadius.bento)
            .padding()
            .background(theme.canvasBackground)
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                if allowsMultiple {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("确定 (\(draftSelection.count))") {
                            onConfirm(draftSelection)
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                }
            }
            .onAppear { isSearchFocused = true }
        }
        #if os(macOS)
        .frame(minWidth: 440, idealWidth: 500, minHeight: 400, idealHeight: 480)
        #endif
    }

    private func clearOptionRow(_ label: String) -> some View {
        let isCleared = draftSelection.isEmpty
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        return Button {
            onConfirm([])
        } label: {
            HStack(spacing: 10) {
                Image(systemName: isCleared ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isCleared ? theme.accentText : theme.secondaryInk)
                Text(label)
                    .font(.subheadline.weight(isCleared ? .semibold : .medium))
                    .foregroundStyle(isCleared ? theme.accentText : Color.primary)
                Spacer()
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
            .background(
                ZStack {
                    shape.fill(isCleared ? theme.cardSurface : theme.wellSurface)
                    if isCleared {
                        shape.fill(theme.accentFill.opacity(theme.isDark ? 0.16 : 0.10))
                    }
                }
            )
            .clipShape(shape)
            .overlay(
                shape.strokeBorder(isCleared ? theme.accentFill : Color.clear, lineWidth: 1.5)
            )
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.proxyCard))
    }

    private func optionRow(_ opt: TargetPickerOption) -> some View {
        let isSelected = draftSelection.contains(opt.id)
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let increased = contrast == .increased
        let badgeStyle = badgeColors(for: opt)

        return Button {
            if allowsMultiple {
                if let idx = draftSelection.firstIndex(of: opt.id) {
                    draftSelection.remove(at: idx)
                } else {
                    draftSelection.append(opt.id)
                }
            } else {
                onConfirm([opt.id])
            }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isSelected ? theme.accentText : theme.secondaryInk)
                VStack(alignment: .leading, spacing: 2) {
                    Text(opt.title)
                        .font(.subheadline.weight(isSelected ? .bold : .semibold))
                        .foregroundStyle(isSelected ? theme.accentText : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if !opt.subtitle.isEmpty {
                        Text(opt.subtitle)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(theme.secondaryInk)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Spacer(minLength: 4)
                if !opt.badge.isEmpty {
                    NexusCapsuleBadge(opt.badge, tint: badgeStyle.tint, fill: badgeStyle.fill)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
            .background(
                ZStack {
                    shape.fill(isSelected ? theme.cardSurface : theme.wellSurface)
                    if isSelected {
                        shape.fill(theme.accentFill.opacity(theme.isDark ? 0.16 : 0.10))
                    }
                }
            )
            .clipShape(shape)
            .overlay(
                shape.strokeBorder(
                    isSelected ? theme.accentFill : (increased ? theme.strongBorder : Color.clear),
                    lineWidth: (isSelected || increased) ? 1.5 : 0.75
                )
            )
            .contentShape(shape)
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.proxyCard))
    }

    private func badgeColors(for opt: TargetPickerOption) -> (tint: Color, fill: Color) {
        if opt.id == "direct" {
            return (theme.signalEmerald, theme.signalEmerald.opacity(theme.pillFillOpacity))
        }
        if opt.id == "block" {
            return (theme.danger, theme.danger.opacity(theme.pillFillOpacity))
        }
        if opt.badge == "策略组" {
            return (theme.accentText, theme.accentFill.opacity(theme.pillFillOpacity))
        }
        return (theme.secondaryInk, theme.insetSurface)
    }
}
#endif
