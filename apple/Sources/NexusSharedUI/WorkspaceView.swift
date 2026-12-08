#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Material You Bento Nodes (`节点`) subtab under `Proxies` (`Groups | Nodes | Subs`):
/// - `22pt` Bento toolbar (search pill, prominent create, import menu) + capsule scope chips
/// - `26pt` Bento container hosting `16pt` tonal node/endpoint cards with capsule protocol/detour badges
///   and circular icon actions (edit, detour, pin, delete)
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
    @Environment(\.colorSchemeContrast) private var contrast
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
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    NexusBentoSearchField("搜索出站、协议、地址…", text: $searchText, accessibilityLabel: "搜索出站", focus: $isSearchFocused)
                    Button {
                        newNodeInitialCategory = scopeFilter == "__endpoints__" ? .l3Endpoint : .proxy
                        showNewNodeSheet = true
                    } label: {
                        Label("新建", systemImage: "plus")
                    }
                    .buttonStyle(NexusProminentButtonStyle())

                    Menu {
                        Button { showImportSheet = true } label: {
                            Label("粘贴链接…", systemImage: "link.badge.plus")
                        }
                        Button { showOvpnImportSheet = true } label: {
                            Label("导入 .ovpn…", systemImage: "doc.badge.plus")
                        }
                    } label: {
                        Label("导入", systemImage: "square.and.arrow.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.accentText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                            #if os(iOS)
                            .frame(minHeight: 44)
                            .contentShape(Rectangle())
                            #endif
                    }
                    #if os(macOS)
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    #endif
                }

                scopeChips
            }
            .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.modeBar)

            if workspace.outbounds.isEmpty {
                ContentUnavailableView {
                    Label("暂无出站", systemImage: "tray")
                } actions: {
                    HStack(spacing: 10) {
                        Button {
                            newNodeInitialCategory = .proxy
                            showNewNodeSheet = true
                        } label: {
                            Label("新建出站", systemImage: "plus")
                        }
                        .buttonStyle(NexusProminentButtonStyle())

                        Button {
                            showImportSheet = true
                        } label: {
                            Label("导入链接", systemImage: "link.badge.plus")
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
            } else if filtered.isEmpty {
                ContentUnavailableView {
                    Label("无匹配出站", systemImage: "magnifyingglass")
                } actions: {
                    Button("重置筛选") {
                        searchText = ""
                        scopeFilter = "__all__"
                    }
                    .buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(filtered) { ob in
                            let detour = ob.detourTarget.isEmpty
                                ? nil
                                : NexusDisplayCopy.outboundTargetDisplayTitle(
                                    workspace.targetDisplayName(for: ob.detourTarget),
                                    fallbackTag: ob.detourTarget
                                )
                            OutboundNodeRow(
                                outbound: ob,
                                detourLabel: detour,
                                onEdit: { editingOutbound = ob },
                                onPickDetour: { detourPickerOutbound = ob },
                                onTogglePin: { onTogglePinOutbound(ob.id) },
                                onDelete: { pendingDeleteOutbound = ob }
                            )
                            .contextMenu {
                                if ob.kind == .protocol {
                                    Button("编辑出站") { editingOutbound = ob }
                                }
                                Button("设置前置") { detourPickerOutbound = ob }
                                Button(ob.pinned ? "取消置顶" : "置顶出站") { onTogglePinOutbound(ob.id) }
                                Divider()
                                Button("删除出站", role: .destructive) { pendingDeleteOutbound = ob }
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.bento)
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
                title: "前置 → \(ob.displayName)",
                options: options,
                selectedIds: ob.detourTarget.isEmpty ? [] : [ob.detourTarget],
                allowsMultiple: false,
                clearTitle: "无前置",
                onConfirm: { selected in
                    onSetOutboundDetour(ob.id, selected.first ?? "")
                    detourPickerOutbound = nil
                },
                onCancel: { detourPickerOutbound = nil }
            )
        }
        .confirmationDialog(
            "删除出站“\(pendingDeleteOutbound?.displayName ?? "")”？",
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
        let increased = contrast == .increased
        return Button {
            scopeFilter = id
        } label: {
            Text(title)
                .font(.caption.weight(active ? .bold : .semibold))
                .padding(.horizontal, 11)
                .padding(.vertical, 6)
                .background(active ? theme.accentFill : theme.wellSurface, in: Capsule())
                .overlay(
                    Capsule().strokeBorder(
                        increased && !active ? theme.strongBorder : Color.clear,
                        lineWidth: 1
                    )
                )
                .foregroundStyle(active ? theme.accentFillInk : theme.secondaryInk)
        }
        .buttonStyle(NexusPillButtonStyle())
        .accessibilityAddTraits(active ? .isSelected : [])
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

    private var protocolBadge: String {
        let proto = resolvedProtocol?.displayTitle ?? outbound.node.protocolName.uppercased()
        if !outbound.node.tls.realityPublicKey.isEmpty { return "\(proto) · REALITY" }
        if outbound.node.tls.enabled { return "\(proto) · TLS" }
        return proto
    }

    private var addressSubtitle: String {
        if resolvedProtocol == .tailscale {
            let host = outbound.node.extra.tsHostname.isEmpty ? outbound.node.extra.tsControlUrl : outbound.node.extra.tsHostname
            return host.isEmpty ? "自动登录" : host
        }
        guard !outbound.node.server.isEmpty else { return outbound.kind.badgeTitle }
        return "\(outbound.node.server):\(outbound.node.port)"
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                nodeMetadata
                Spacer(minLength: 6)
                nodeActions
            }
            VStack(alignment: .leading, spacing: 8) {
                nodeMetadata
                HStack(spacing: 8) {
                    nodeActions
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(theme.wellSurface, in: shape)
    }

    private var nodeMetadata: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                if outbound.pinned {
                    Image(systemName: "pin.fill")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(theme.accentText)
                }
                Text(outbound.displayName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                NexusCapsuleBadge(protocolBadge, tint: theme.secondaryInk, fill: theme.insetSurface)
                if outbound.detourBroken {
                    NexusCapsuleBadge("前置缺失", tint: theme.danger, fill: theme.danger.opacity(theme.pillFillOpacity))
                } else if let detourLabel {
                    NexusCapsuleBadge("→ \(detourLabel)", tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
                }
            }
            Text(addressSubtitle)
                .font(.caption.monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    @ViewBuilder
    private var nodeActions: some View {
        if outbound.kind == .protocol {
            NexusCircleIconButton(
                systemImage: "pencil",
                tint: theme.secondaryInk,
                fill: theme.cardSurface,
                tooltip: "编辑出站",
                action: onEdit
            )
        }
        NexusCircleIconButton(
            systemImage: "arrow.triangle.branch",
            tint: detourLabel != nil ? theme.accentText : theme.secondaryInk,
            fill: detourLabel != nil ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.cardSurface,
            tooltip: "设置前置",
            action: onPickDetour
        )
        NexusCircleIconButton(
            systemImage: outbound.pinned ? "pin.slash" : "pin",
            tint: outbound.pinned ? theme.accentText : theme.secondaryInk,
            fill: outbound.pinned ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.cardSurface,
            tooltip: outbound.pinned ? "取消置顶" : "置顶",
            action: onTogglePin
        )
        NexusCircleIconButton(
            systemImage: "trash",
            tint: theme.danger,
            fill: theme.danger.opacity(theme.pillFillOpacity),
            tooltip: "删除出站",
            role: .destructive,
            action: onDelete
        )
    }
}
#endif
