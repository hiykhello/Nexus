#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Subscriptions (`订阅`) subtab under `Proxies` (`Groups | Nodes | Subs`). Never labeled "Groups".
public struct ProxiesSubscriptionsPane: View {
    public let workspace: WorkspaceDocument
    public let onAddSubscription: (String, String, WorkspaceSubscriptionKind) -> Void
    public let onRefreshSubscription: (String) -> Void
    public let onDeleteSubscription: (String) -> Void

    @State private var showAddSheet: Bool = false
    @State private var draftName: String = ""
    @State private var draftURL: String = ""
    @State private var draftKind: WorkspaceSubscriptionKind = .nodeList
    @State private var pendingDeleteSub: WorkspaceSubscriptionItem?
    @Environment(\.nexusTheme) private var theme

    public init(
        workspace: WorkspaceDocument,
        onAddSubscription: @escaping (String, String, WorkspaceSubscriptionKind) -> Void,
        onRefreshSubscription: @escaping (String) -> Void,
        onDeleteSubscription: @escaping (String) -> Void
    ) {
        self.workspace = workspace
        self.onAddSubscription = onAddSubscription
        self.onRefreshSubscription = onRefreshSubscription
        self.onDeleteSubscription = onDeleteSubscription
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("订阅 (\(workspace.subscriptions.count))")
                    .font(.headline)
                Spacer()
                Button {
                    draftName = ""
                    draftURL = ""
                    draftKind = .nodeList
                    showAddSheet = true
                } label: {
                    Label("添加订阅", systemImage: "plus")
                }
                .buttonStyle(NexusProminentButtonStyle())
            }

            if workspace.subscriptions.isEmpty {
                ContentUnavailableView {
                    Label("暂无订阅", systemImage: "antenna.radiowaves.left.and.right")
                } actions: {
                    Button("添加订阅") { showAddSheet = true }
                        .buttonStyle(NexusProminentButtonStyle())
                }
            } else {
                List(workspace.subscriptions) { sub in
                    subscriptionRow(sub)
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button("删除", role: .destructive) { pendingDeleteSub = sub }
                        }
                }
                .scrollContentBackground(.hidden)
            }
        }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                Form {
                    TextField("名称", text: $draftName)
                    TextField("订阅链接 (https://...)", text: $draftURL)
                    Picker("类型", selection: $draftKind) {
                        ForEach(WorkspaceSubscriptionKind.allCases, id: \.self) { kind in
                            Text(kind.badgeTitle).tag(kind)
                        }
                    }
                    .pickerStyle(.segmented)
                }
                .formStyle(.grouped)
                .navigationTitle("添加订阅")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showAddSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("添加") {
                            let url = draftURL.trimmingCharacters(in: .whitespacesAndNewlines)
                            let name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !url.isEmpty {
                                onAddSubscription(name.isEmpty ? "订阅" : name, url, draftKind)
                                showAddSheet = false
                            }
                        }
                        .disabled(draftURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            #if os(macOS)
            .frame(minWidth: 400, minHeight: 220)
            #endif
        }
        .confirmationDialog(
            "删除订阅“\(pendingDeleteSub?.displayName ?? "")”？",
            isPresented: Binding(
                get: { pendingDeleteSub != nil },
                set: { if !$0 { pendingDeleteSub = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                if let target = pendingDeleteSub { onDeleteSubscription(target.id) }
                pendingDeleteSub = nil
            }
            Button("取消", role: .cancel) { pendingDeleteSub = nil }
        }
    }

    private func subscriptionRow(_ sub: WorkspaceSubscriptionItem) -> some View {
        let nodeCount = workspace.outbounds.filter { $0.subscriptionId == sub.id }.count
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(sub.displayName)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                Text(sub.kind.badgeTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(theme.wellSurface, in: Capsule())
                Text("\(nodeCount) 节点")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                if sub.defaultDetourBroken {
                    Text("前置缺失")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(theme.danger)
                }
                Spacer()
                Button("更新") { onRefreshSubscription(sub.id) }
                    .buttonStyle(.bordered)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #else
                    .controlSize(.small)
                    #endif
                Button(role: .destructive) { pendingDeleteSub = sub } label: {
                    Image(systemName: "trash")
                        #if os(iOS)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("删除订阅")
            }
            if !sub.url.isEmpty {
                let displayURL = WorkspaceSecretVault.hasAnyKeychainScheme(sub.url)
                    ? "钥匙串凭据"
                    : sub.url
                Text(displayURL)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            if sub.usage.hasQuota {
                let used = UInt64(max(0, sub.usage.usedBytes))
                let total = UInt64(max(1, sub.usage.totalBytes))
                let fraction = min(1.0, Double(used) / Double(total))
                ProgressView(value: fraction)
                    .tint(fraction >= 0.90 ? theme.danger : (fraction >= 0.75 ? theme.warning : theme.signalEmeraldFill))
                Text("\(NexusByteFormat.bytes(used)) / \(NexusByteFormat.bytes(total))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

/// Modal editor for creating a Policy Group (`策略组`) with virtualized member selection.
internal struct GroupEditorSheet: View {
    let workspace: WorkspaceDocument
    let onSave: (WorkspaceGroup) -> Void
    let onCancel: () -> Void

    @State private var name: String = ""
    @State private var mode: String = "selector"
    @State private var subscriptionFilter: String = "*"
    @State private var includeRegex: String = ""
    @State private var excludeRegex: String = ""
    @State private var staticMembers: [String] = []
    @State private var showMemberPicker: Bool = false

    private let modes = ["selector", "url-test", "fallback", "load-balance"]

    var body: some View {
        NavigationStack {
            Form {
                TextField("策略组名称", text: $name)
                Picker("模式", selection: $mode) {
                    ForEach(modes, id: \.self) { m in Text(NexusDisplayCopy.groupModeTitle(m)).tag(m) }
                }
                Picker("订阅筛选", selection: $subscriptionFilter) {
                    Text("全部订阅").tag("*")
                    Text("不按订阅筛选").tag("")
                    ForEach(workspace.subscriptions) { sub in
                        Text(sub.displayName).tag(sub.id)
                    }
                }
                TextField("包含正则", text: $includeRegex)
                TextField("排除正则", text: $excludeRegex)
                HStack {
                    Text("静态成员")
                    Spacer()
                    Button("已选 \(staticMembers.count) 项") { showMemberPicker = true }
                        .buttonStyle(.bordered)
                        #if os(iOS)
                        .frame(minHeight: 44)
                        #endif
                }
            }
            .formStyle(.grouped)
            .navigationTitle("新建策略组")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("创建") {
                        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        let id = WorkspaceTagGenerator.makeFreshV2ID(
                            prefix: "grp_",
                            existing: Set(workspace.groups.map(\.id))
                        )
                        var filters: [WorkspaceGroupFilter] = []
                        if !subscriptionFilter.isEmpty {
                            filters.append(WorkspaceGroupFilter(
                                subscriptionId: subscriptionFilter,
                                includeRegex: includeRegex.trimmingCharacters(in: .whitespacesAndNewlines),
                                excludeRegex: excludeRegex.trimmingCharacters(in: .whitespacesAndNewlines)
                            ))
                        }
                        let grp = WorkspaceGroup(
                            id: id,
                            name: cleanName.isEmpty ? "策略组" : cleanName,
                            mode: mode,
                            staticMembers: staticMembers,
                            filters: filters,
                            sortOrder: workspace.groups.count
                        )
                        onSave(grp)
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .sheet(isPresented: $showMemberPicker) {
                VirtualizedTargetPickerSheet(
                    title: "选择成员",
                    options: TargetPickerOption.allTargets(from: workspace),
                    selectedIds: staticMembers,
                    allowsMultiple: true,
                    onConfirm: { ids in
                        staticMembers = ids
                        showMemberPicker = false
                    },
                    onCancel: { showMemberPicker = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 300)
        #endif
    }
}
#endif
