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

/// Searchable virtualized `LazyVStack` modal picker for 500–2000+ targets (groups, leaf detours, scheme targets).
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
            VStack(alignment: .leading, spacing: 10) {
                TextField("搜索…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .focused($isSearchFocused)
                if let clearTitle, !allowsMultiple {
                    Button {
                        onConfirm([])
                    } label: {
                        HStack {
                            Text(clearTitle)
                                .font(.subheadline)
                            Spacer()
                            if draftSelection.isEmpty {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(theme.accentText)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(theme.wellSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                if filteredOptions.isEmpty {
                    ContentUnavailableView("无匹配项", systemImage: "magnifyingglass")
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(filteredOptions) { opt in
                                optionRow(opt)
                            }
                        }
                    }
                }
            }
            .padding()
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
        .frame(minWidth: 420, idealWidth: 480, minHeight: 380, idealHeight: 460)
        #endif
    }

    private func optionRow(_ opt: TargetPickerOption) -> some View {
        let isSelected = draftSelection.contains(opt.id)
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
            HStack(spacing: 8) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isSelected ? theme.accentText : .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(opt.title)
                        .font(.subheadline.weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if !opt.subtitle.isEmpty {
                        Text(opt.subtitle)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Spacer(minLength: 4)
                if !opt.badge.isEmpty {
                    Text(opt.badge)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(theme.wellSurface, in: Capsule())
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                isSelected ? theme.accentFill.opacity(0.12) : theme.cardSurface,
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
#endif
