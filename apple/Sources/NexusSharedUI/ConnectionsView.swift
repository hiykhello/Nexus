#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Material You Bento active connections browser:
/// - Equal `22pt` continuous-corner Bento KPI stat cards (Active, Download, Upload)
/// - `22pt` pill filter toolbar (search, path filter, sort, refresh, disconnect all)
/// - `26pt` Bento container hosting `16pt` tonal connection row cards (zero flat table lines)
/// - macOS dismissible `.inspector` / iOS `.sheet` hosting `26pt` `ConnectionDetailCard`
public struct ConnectionsView: View {
    public let connections: [ActiveConnectionSnapshot]
    public let selectedDetail: ActiveConnectionSnapshot?
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onRefresh: () -> Void
    public let onInspect: (String) -> Void
    public let onDismissDetail: () -> Void
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onQuickRule: ((String, String) -> Void)?
    public let onClose: (String) -> Void
    public let onCloseAll: () -> Void

    @State private var filterText: String = ""
    @State private var pathFilter: PathFilter = .all
    @State private var sortKind: SortKind = .downloadDesc
    @State private var showCloseAllConfirm: Bool = false
    @State private var selectedRowID: ActiveConnectionSnapshot.ID?
    @FocusState private var isFilterFocused: Bool
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private enum PathFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case proxy = "代理"
        case direct = "直连"
        var id: String { rawValue }
    }

    private enum SortKind: String, CaseIterable, Identifiable {
        case downloadDesc = "下载最多"
        case uploadDesc = "上传最多"
        case durationDesc = "时长最长"
        case targetAsc = "目标名称"
        var id: String { rawValue }
    }

    public init(
        connections: [ActiveConnectionSnapshot],
        selectedDetail: ActiveConnectionSnapshot?,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onRefresh: @escaping () -> Void,
        onInspect: @escaping (String) -> Void,
        onDismissDetail: @escaping () -> Void = {},
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onQuickRule: ((String, String) -> Void)? = nil,
        onClose: @escaping (String) -> Void,
        onCloseAll: @escaping () -> Void
    ) {
        self.connections = connections
        self.selectedDetail = selectedDetail
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onRefresh = onRefresh
        self.onInspect = onInspect
        self.onDismissDetail = onDismissDetail
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onQuickRule = onQuickRule
        self.onClose = onClose
        self.onCloseAll = onCloseAll
    }

    private func computeFilteredConnections() -> [ActiveConnectionSnapshot] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = connections.filter { conn in
            switch pathFilter {
            case .all: break
            case .direct:
                if conn.path.lowercased() != "direct" && conn.outbound.lowercased() != "direct" { return false }
            case .proxy:
                if conn.path.lowercased() == "direct" || conn.outbound.lowercased() == "direct" { return false }
            }
            guard !q.isEmpty else { return true }
            let normOut = NexusDisplayCopy.outboundTargetDisplayTitle(conn.outboundDisplayTitle, fallbackTag: conn.outbound).lowercased()
            return conn.protocolName.lowercased().contains(q)
                || conn.path.lowercased().contains(q)
                || conn.outbound.lowercased().contains(q)
                || conn.outboundDisplayTitle.lowercased().contains(q)
                || normOut.contains(q)
                || conn.inbound.lowercased().contains(q)
                || conn.target.lowercased().contains(q)
                || conn.processPath.lowercased().contains(q)
                || String(conn.destinationPort).contains(q)
        }
        return filtered.sorted { lhs, rhs in
            switch sortKind {
            case .downloadDesc:
                return lhs.downloadBytes != rhs.downloadBytes ? lhs.downloadBytes > rhs.downloadBytes : lhs.id < rhs.id
            case .uploadDesc:
                return lhs.uploadBytes != rhs.uploadBytes ? lhs.uploadBytes > rhs.uploadBytes : lhs.id < rhs.id
            case .durationDesc:
                return lhs.durationMs != rhs.durationMs ? lhs.durationMs > rhs.durationMs : lhs.id < rhs.id
            case .targetAsc:
                if lhs.target != rhs.target {
                    return lhs.target.localizedCaseInsensitiveCompare(rhs.target) == .orderedAscending
                }
                return lhs.id < rhs.id
            }
        }
    }

    private struct ConnectionAggregates {
        let filtered: [ActiveConnectionSnapshot]
        let totalUpload: UInt64
        let totalDownload: UInt64
        let maxTotalBytes: UInt64

        init(filtered: [ActiveConnectionSnapshot]) {
            self.filtered = filtered
            var up: UInt64 = 0
            var down: UInt64 = 0
            var peak: UInt64 = 1
            for conn in filtered {
                up &+= conn.uploadBytes
                down &+= conn.downloadBytes
                let total = conn.uploadBytes &+ conn.downloadBytes
                if total > peak { peak = total }
            }
            self.totalUpload = up
            self.totalDownload = down
            self.maxTotalBytes = peak
        }
    }

    private var detailPresentedBinding: Binding<Bool> {
        Binding(
            get: { selectedDetail != nil },
            set: { isPresented in
                if !isPresented {
                    selectedRowID = nil
                    onDismissDetail()
                }
            }
        )
    }

    public var body: some View {
        let aggregates = ConnectionAggregates(filtered: computeFilteredConnections())
        VStack(alignment: .leading, spacing: 12) {
            kpiCardsRow(aggregates: aggregates)
            filterToolbar
            mainContent(aggregates: aggregates)
        }
        .padding()
        #if os(macOS)
        .inspector(isPresented: detailPresentedBinding) {
            if let detail = selectedDetail {
                ScrollView {
                    ConnectionDetailCard(
                        detail: detail,
                        maxTotalBytes: aggregates.maxTotalBytes,
                        onDiagnoseDomain: onDiagnoseDomain,
                        onQuickRule: onQuickRule,
                        onClose: {
                            onClose(detail.id)
                            selectedRowID = nil
                            onDismissDetail()
                        },
                        onDismiss: {
                            selectedRowID = nil
                            onDismissDetail()
                        }
                    )
                    .padding()
                }
                .background(theme.canvasBackground)
                .inspectorColumnWidth(min: 300, ideal: 340, max: 440)
            }
        }
        #else
        .sheet(isPresented: detailPresentedBinding) {
            if let detail = selectedDetail {
                NavigationStack {
                    ScrollView {
                        ConnectionDetailCard(
                            detail: detail,
                            maxTotalBytes: aggregates.maxTotalBytes,
                            onDiagnoseDomain: onDiagnoseDomain,
                            onQuickRule: onQuickRule,
                            onClose: {
                                onClose(detail.id)
                                selectedRowID = nil
                                onDismissDetail()
                            },
                            onDismiss: nil
                        )
                        .padding()
                    }
                    .background(theme.canvasBackground)
                    .navigationTitle("连接详情")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("完成") {
                                selectedRowID = nil
                                onDismissDetail()
                            }
                        }
                    }
                }
            }
        }
        #endif
        .confirmationDialog(
            "断开全部 \(connections.count) 个连接？",
            isPresented: $showCloseAllConfirm,
            titleVisibility: .visible
        ) {
            Button("断开全部", role: .destructive, action: onCloseAll)
            Button("取消", role: .cancel) {}
        }
        .onAppear { consumePendingSearchFocusIfNeeded() }
        .onChange(of: focusSearchTrigger) { _, _ in consumePendingSearchFocusIfNeeded() }
        .onChange(of: selectedRowID) { _, newID in
            if let newID {
                if selectedDetail?.id != newID { onInspect(newID) }
            } else {
                onDismissDetail()
            }
        }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch {
            isFilterFocused = true
            onConsumeSearchFocus()
        }
    }

    private var isCompactLayout: Bool {
        #if os(iOS)
        return sizeClass == .compact
        #else
        return false
        #endif
    }

    private func triggerInspect(_ id: String) {
        if selectedRowID == id {
            if selectedDetail?.id != id { onInspect(id) }
        } else {
            selectedRowID = id
        }
    }

    @ViewBuilder
    private func kpiCardsRow(aggregates: ConnectionAggregates) -> some View {
        let countCaption = aggregates.filtered.count == connections.count
            ? "活跃会话"
            : "筛选自 \(connections.count)"
        let cards = Group {
            NexusBentoKpiCard(
                title: "活跃连接",
                value: "\(aggregates.filtered.count)",
                subtitle: countCaption,
                systemImage: "network",
                tint: theme.accentText,
                compact: isCompactLayout
            )
            NexusBentoKpiCard(
                title: "总下载",
                value: NexusByteFormat.bytes(aggregates.totalDownload),
                subtitle: "下行流量",
                systemImage: "arrow.down",
                tint: theme.rxLine,
                compact: isCompactLayout
            )
            NexusBentoKpiCard(
                title: "总上传",
                value: NexusByteFormat.bytes(aggregates.totalUpload),
                subtitle: "上行流量",
                systemImage: "arrow.up",
                tint: theme.txLine,
                compact: isCompactLayout
            )
        }
        if dynamicTypeSize.isAccessibilitySize {
            VStack(spacing: 10) { cards }
        } else {
            HStack(spacing: isCompactLayout ? 8 : 12) { cards }
        }
    }

    private var filterToolbar: some View {
        VStack(alignment: .leading, spacing: 10) {
            if isCompactLayout {
                NexusBentoSearchField("搜索目标、协议、出站…", text: $filterText, accessibilityLabel: "搜索连接", focus: $isFilterFocused)
                HStack(spacing: 8) {
                    pathFilterPills
                    Spacer(minLength: 4)
                    sortMenuPill
                    refreshCircleButton
                    disconnectAllPillButton
                }
            } else {
                HStack(spacing: 10) {
                    NexusBentoSearchField("搜索目标、协议、出站…", text: $filterText, accessibilityLabel: "搜索连接", focus: $isFilterFocused)
                    pathFilterPills
                    sortMenuPill
                    refreshCircleButton
                    disconnectAllPillButton
                }
            }
        }
        .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.modeBar)
    }

    private var pathFilterPills: some View {
        HStack(spacing: 3) {
            ForEach(PathFilter.allCases) { item in
                let active = pathFilter == item
                Button {
                    pathFilter = item
                } label: {
                    Text(item.rawValue)
                        .font(.caption.weight(active ? .bold : .semibold))
                        .foregroundStyle(active ? theme.accentFillInk : theme.secondaryInk)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(active ? theme.accentFill : Color.clear, in: Capsule())
                }
                .buttonStyle(NexusPillButtonStyle())
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: Capsule())
    }

    private var sortMenuPill: some View {
        Menu {
            ForEach(SortKind.allCases) { kind in
                Button {
                    sortKind = kind
                } label: {
                    if sortKind == kind {
                        Label(kind.rawValue, systemImage: "checkmark")
                    } else {
                        Text(kind.rawValue)
                    }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "arrow.up.arrow.down")
                    .font(.caption2.weight(.semibold))
                if !isCompactLayout {
                    Text(sortKind.rawValue)
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                }
            }
            .foregroundStyle(theme.secondaryInk)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(theme.wellSurface, in: Capsule())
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
        .nexusTooltip("排序方式")
        .accessibilityLabel("排序：\(sortKind.rawValue)")
    }

    private var refreshCircleButton: some View {
        NexusCircleIconButton(
            systemImage: "arrow.clockwise",
            tint: theme.secondaryInk,
            fill: theme.wellSurface,
            tooltip: "刷新连接",
            action: onRefresh
        )
    }

    private var disconnectAllPillButton: some View {
        Button(role: .destructive) {
            showCloseAllConfirm = true
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "xmark.circle")
                    .font(.caption.weight(.semibold))
                if !isCompactLayout {
                    Text("断开全部")
                        .font(.caption.weight(.semibold))
                }
            }
            .foregroundStyle(connections.isEmpty ? theme.secondaryInk : theme.danger)
            .padding(.horizontal, isCompactLayout ? 10 : 12)
            .padding(.vertical, 7)
            .background(
                connections.isEmpty ? theme.wellSurface : theme.danger.opacity(theme.pillFillOpacity),
                in: Capsule()
            )
        }
        .buttonStyle(NexusPillButtonStyle())
        .disabled(connections.isEmpty)
        .accessibilityLabel("断开全部连接")
    }

    @ViewBuilder
    private func mainContent(aggregates: ConnectionAggregates) -> some View {
        if connections.isEmpty {
            ContentUnavailableView {
                Label("暂无连接", systemImage: "network")
            } actions: {
                Button("刷新", action: onRefresh)
                    .buttonStyle(NexusProminentButtonStyle())
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
        } else if aggregates.filtered.isEmpty {
            let trimmed = filterText.trimmingCharacters(in: .whitespacesAndNewlines)
            ContentUnavailableView {
                Label(
                    trimmed.isEmpty ? "无匹配连接" : "未找到“\(trimmed)”",
                    systemImage: trimmed.isEmpty ? "line.3.horizontal.decrease.circle" : "magnifyingglass"
                )
            } actions: {
                Button("重置筛选") {
                    filterText = ""
                    pathFilter = .all
                }
                .buttonStyle(.bordered)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(aggregates.filtered) { conn in
                        ConnectionRowCard(
                            conn: conn,
                            maxTotalBytes: aggregates.maxTotalBytes,
                            isSelected: selectedRowID == conn.id || selectedDetail?.id == conn.id,
                            onSelect: { triggerInspect(conn.id) },
                            onClose: { onClose(conn.id) }
                        )
                        .contextMenu {
                            Button("查看详情") { triggerInspect(conn.id) }
                            if let onDiagnoseDomain, !conn.target.isEmpty {
                                Button("诊断域名") { onDiagnoseDomain(conn.target) }
                            }
                            if let onQuickRule, !conn.target.isEmpty {
                                let host = DomainRouteExplainer.normalizeHost(conn.target)
                                if !host.isEmpty {
                                    Menu("添加规则") {
                                        Button("直连") { onQuickRule(host, "direct") }
                                        Button("代理") { onQuickRule(host, WorkspaceDocument.canonicalProxyGroupId) }
                                        Button("拦截") { onQuickRule(host, "block") }
                                    }
                                }
                            }
                            Divider()
                            Button("断开", role: .destructive) { onClose(conn.id) }
                        }
                    }
                }
                .padding(.vertical, 2)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.bento)
        }
    }
}
#endif
