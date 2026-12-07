#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Virtualized Nodes (`节点`) subtab under `Proxies` (`Groups | Nodes | Subs`).
/// Displays leaf proxy nodes & L3 endpoints with scope chips (`全部` / `手动` / `L3 端点` / subscription),
/// full manual create/edit, `.ovpn` + share-link import, leaf-only `Detour` picker, pin toggle, and delete.
public struct ProxiesNodesPane: View {
    public let workspace: WorkspaceDocument
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onImportShareLink: (String) -> Void
    public let onSaveOutbound: (WorkspaceOutbound) -> Void
    public let onImportOvpn: (String, String?) -> Void
    public let onDeleteOutbound: (String) -> Void
    public let onTogglePinOutbound: (String) -> Void
    public let onSetOutboundDetour: (String, String) -> Void

    @State private var scopeFilter: String = "__all__"
    @State private var searchText: String = ""
    @State private var shareLinkInput: String = ""
    @State private var showImportSheet: Bool = false
    @State private var showOvpnImportSheet: Bool = false
    @State private var showNewNodeSheet: Bool = false
    @State private var newNodeInitialCategory: WorkspaceNodeCategory = .proxy
    @State private var editingOutbound: WorkspaceOutbound?
    @State private var pendingDeleteOutbound: WorkspaceOutbound?
    @State private var detourPickerOutbound: WorkspaceOutbound?
    @FocusState private var isSearchFocused: Bool
    @Environment(\.nexusTheme) private var theme

    public init(
        workspace: WorkspaceDocument,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onImportShareLink: @escaping (String) -> Void,
        onSaveOutbound: @escaping (WorkspaceOutbound) -> Void = { _ in },
        onImportOvpn: @escaping (String, String?) -> Void = { _, _ in },
        onDeleteOutbound: @escaping (String) -> Void,
        onTogglePinOutbound: @escaping (String) -> Void,
        onSetOutboundDetour: @escaping (String, String) -> Void
    ) {
        self.workspace = workspace
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onImportShareLink = onImportShareLink
        self.onSaveOutbound = onSaveOutbound
        self.onImportOvpn = onImportOvpn
        self.onDeleteOutbound = onDeleteOutbound
        self.onTogglePinOutbound = onTogglePinOutbound
        self.onSetOutboundDetour = onSetOutboundDetour
    }

    private var filteredOutbounds: [WorkspaceOutbound] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return workspace.outbounds.filter { ob in
            switch scopeFilter {
            case "__all__": break
            case "__manual__":
                if !ob.subscriptionId.isEmpty { return false }
            case "__endpoints__":
                if WorkspaceNodeProtocol.fromWire(ob.node.protocolName)?.isL3Endpoint != true { return false }
            default:
                if ob.subscriptionId != scopeFilter { return false }
            }
            guard !q.isEmpty else { return true }
            return ob.displayName.lowercased().contains(q)
                || ob.tag.lowercased().contains(q)
                || ob.node.protocolName.lowercased().contains(q)
                || ob.node.server.lowercased().contains(q)
        }
    }

    public var body: some View {
        let filtered = filteredOutbounds
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TextField("搜索节点 / 协议 / 地址…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .focused($isSearchFocused)
                Button {
                    newNodeInitialCategory = scopeFilter == "__endpoints__" ? .l3Endpoint : .proxy
                    showNewNodeSheet = true
                } label: {
                    Label("新建", systemImage: "plus")
                }
                .buttonStyle(NexusProminentButtonStyle())
                Menu {
                    Button {
                        showImportSheet = true
                    } label: {
                        Label("粘贴节点链接…", systemImage: "link.badge.plus")
                    }
                    Button {
                        showOvpnImportSheet = true
                    } label: {
                        Label("导入 .ovpn…", systemImage: "doc.badge.plus")
                    }
                } label: {
                    Label("导入", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
            }

            scopeChips

            if workspace.outbounds.isEmpty {
                ContentUnavailableView {
                    Label("暂无节点", systemImage: "tray")
                } actions: {
                    Menu {
                        Button {
                            newNodeInitialCategory = .proxy
                            showNewNodeSheet = true
                        } label: {
                            Label("新建节点", systemImage: "plus")
                        }
                        Button {
                            showImportSheet = true
                        } label: {
                            Label("导入链接", systemImage: "link.badge.plus")
                        }
                        Button {
                            showOvpnImportSheet = true
                        } label: {
                            Label("导入 .ovpn", systemImage: "doc.badge.plus")
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Label("添加节点", systemImage: "plus")
                            Image(systemName: "chevron.down")
                                .font(.caption2.weight(.semibold))
                                .accessibilityHidden(true)
                        }
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(theme.accentFillInk)
                        .padding(.horizontal, 14)
                        #if os(iOS)
                        .padding(.vertical, 10)
                        .frame(minHeight: 44)
                        #else
                        .padding(.vertical, 6)
                        #endif
                        .background(theme.accentFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    #if os(macOS)
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    #endif
                }
            } else if filtered.isEmpty {
                ContentUnavailableView {
                    Label("无匹配节点", systemImage: "magnifyingglass")
                } actions: {
                    Button("重置筛选") {
                        searchText = ""
                        scopeFilter = "__all__"
                    }
                    .buttonStyle(.bordered)
                }
            } else {
                List(filtered) { ob in
                    OutboundNodeRow(
                        outbound: ob,
                        detourLabel: ob.detourTarget.isEmpty ? nil : workspace.targetDisplayName(for: ob.detourTarget),
                        onEdit: { editingOutbound = ob },
                        onPickDetour: { detourPickerOutbound = ob },
                        onTogglePin: { onTogglePinOutbound(ob.id) },
                        onDelete: { pendingDeleteOutbound = ob }
                    )
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button("删除", role: .destructive) { pendingDeleteOutbound = ob }
                    }
                }
                .scrollContentBackground(.hidden)
            }
        }
        .sheet(isPresented: $showNewNodeSheet) {
            NodeEndpointEditorSheet(
                workspace: workspace,
                editingOutbound: nil,
                initialCategory: newNodeInitialCategory,
                onSave: { ob in
                    onSaveOutbound(ob)
                    showNewNodeSheet = false
                },
                onCancel: { showNewNodeSheet = false }
            )
        }
        .sheet(item: $editingOutbound) { ob in
            NodeEndpointEditorSheet(
                workspace: workspace,
                editingOutbound: ob,
                onSave: { updated in
                    onSaveOutbound(updated)
                    editingOutbound = nil
                },
                onCancel: { editingOutbound = nil }
            )
        }
        .sheet(isPresented: $showOvpnImportSheet) {
            OvpnImportSheet(
                onImport: { rawText, suggestedName in
                    onImportOvpn(rawText, suggestedName)
                    showOvpnImportSheet = false
                },
                onCancel: { showOvpnImportSheet = false }
            )
        }
        .sheet(isPresented: $showImportSheet) {
            ShareLinkImportSheet(
                shareLinkInput: $shareLinkInput,
                onCancel: { showImportSheet = false },
                onImport: { uri in
                    onImportShareLink(uri)
                    shareLinkInput = ""
                    showImportSheet = false
                }
            )
        }
        .sheet(item: $detourPickerOutbound) { ob in
            let disallowed = Set(workspace.outbounds.filter {
                $0.id == ob.id || workspace.wouldCreateDetourCycle(outboundId: ob.id, targetId: $0.id)
            }.map(\.id))
            let options = TargetPickerOption.allTargets(
                from: workspace,
                includeBuiltins: false,
                includeGroups: false,
                includeOutbounds: true,
                excludingIds: disallowed
            )
            VirtualizedTargetPickerSheet(
                title: "前置代理 · \(ob.displayName)",
                options: options,
                selectedIds: ob.detourTarget.isEmpty ? [] : [ob.detourTarget],
                allowsMultiple: false,
                clearTitle: "无",
                onConfirm: { selected in
                    onSetOutboundDetour(ob.id, selected.first ?? "")
                    detourPickerOutbound = nil
                },
                onCancel: { detourPickerOutbound = nil }
            )
        }
        .confirmationDialog(
            "删除节点“\(pendingDeleteOutbound?.displayName ?? "")”？",
            isPresented: Binding(
                get: { pendingDeleteOutbound != nil },
                set: { if !$0 { pendingDeleteOutbound = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                if let target = pendingDeleteOutbound { onDeleteOutbound(target.id) }
                pendingDeleteOutbound = nil
            }
            Button("取消", role: .cancel) { pendingDeleteOutbound = nil }
        }
        .onAppear { consumeSearchFocus() }
        .onChange(of: focusSearchTrigger) { _, _ in consumeSearchFocus() }
    }

    private func consumeSearchFocus() {
        if shouldAutoFocusSearch {
            isSearchFocused = true
            onConsumeSearchFocus()
        }
    }

    private var scopeChips: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                scopeChip(id: "__all__", title: "全部 (\(workspace.outbounds.count))")
                scopeChip(id: "__manual__", title: "手动")
                scopeChip(id: "__endpoints__", title: "网络协议 (\(workspace.l3EndpointsCount))")
                ForEach(workspace.subscriptions) { sub in
                    scopeChip(id: sub.id, title: sub.displayName)
                }
            }
        }
        .scrollIndicators(.hidden)
    }

    private func scopeChip(id: String, title: String) -> some View {
        let active = scopeFilter == id
        return Button {
            scopeFilter = id
        } label: {
            Text(title)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(active ? theme.accentFill.opacity(0.16) : theme.wellSurface, in: Capsule())
                .foregroundStyle(active ? theme.accentText : .secondary)
        }
        .buttonStyle(NexusPillButtonStyle())
    }
}

private struct OutboundNodeRow: View {
    let outbound: WorkspaceOutbound
    let detourLabel: String?
    let onEdit: () -> Void
    let onPickDetour: () -> Void
    let onTogglePin: () -> Void
    let onDelete: () -> Void
    @Environment(\.nexusTheme) private var theme

    private var resolvedProtocol: WorkspaceNodeProtocol? {
        WorkspaceNodeProtocol.fromWire(outbound.node.protocolName)
    }

    private var endpointText: String {
        let proto = resolvedProtocol?.displayTitle ?? outbound.node.protocolName.uppercased()
        if resolvedProtocol == .tailscale {
            let host = outbound.node.extra.tsHostname.isEmpty ? outbound.node.extra.tsControlUrl : outbound.node.extra.tsHostname
            return host.isEmpty ? "\(proto) · 自动登录" : "\(proto) · \(host)"
        }
        guard !outbound.node.server.isEmpty else { return outbound.kind.badgeTitle }
        let sec = !outbound.node.tls.realityPublicKey.isEmpty ? " · REALITY" : (outbound.node.tls.enabled ? " · TLS" : "")
        return "\(proto)\(sec) · \(outbound.node.server):\(outbound.node.port)"
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                nodeMetadata
                Spacer(minLength: 4)
                nodeActions
            }
            VStack(alignment: .leading, spacing: 6) {
                nodeMetadata
                HStack(spacing: 8) {
                    nodeActions
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(.vertical, 2)
    }

    private var nodeMetadata: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                if outbound.pinned {
                    Image(systemName: "pin.fill")
                        .font(.caption2)
                        .foregroundStyle(theme.accentText)
                }
                Text(outbound.displayName)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .truncationMode(.middle)
                if outbound.detourBroken {
                    Text("前置缺失")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(theme.danger)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
                } else if let detourLabel {
                    Text("前置 · \(detourLabel)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(theme.wellSurface, in: Capsule())
                }
            }
            Text(endpointText)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    @ViewBuilder
    private var nodeActions: some View {
        if outbound.kind == .protocol {
            Button("编辑", action: onEdit)
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #else
                .controlSize(.small)
                #endif
        }
        Button("前置", action: onPickDetour)
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .controlSize(.small)
            #endif
        Button(action: onTogglePin) {
            Image(systemName: outbound.pinned ? "pin.slash" : "pin")
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #endif
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(outbound.pinned ? "取消置顶" : "置顶")
        Button(role: .destructive, action: onDelete) {
            Image(systemName: "trash")
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #endif
        }
        .buttonStyle(.borderless)
        .accessibilityLabel("删除节点")
    }
}
#endif
