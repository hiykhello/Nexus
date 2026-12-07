#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Cross-platform active connections browser:
/// - macOS: native sortable `Table` + `.contextMenu` + dismissible `.inspector`
/// - iOS/iPadOS: adaptive `List` + `.swipeActions` + dismissible `.sheet`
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
    public let onClose: (String) -> Void
    public let onCloseAll: () -> Void

    @State private var filterText: String = ""
    @State private var pathFilter: PathFilter = .all
    @State private var showCloseAllConfirm: Bool = false
    @State private var selectedRowID: ActiveConnectionSnapshot.ID?
    #if os(macOS)
    @State private var sortOrder: [KeyPathComparator<ActiveConnectionSnapshot>] = [
        KeyPathComparator(\ActiveConnectionSnapshot.downloadBytes, order: .reverse),
    ]
    #endif
    @FocusState private var isFilterFocused: Bool
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private enum PathFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case proxy = "代理"
        case direct = "直连"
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
        self.onClose = onClose
        self.onCloseAll = onCloseAll
    }

    private func computeFilteredConnections() -> [ActiveConnectionSnapshot] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return connections.filter { conn in
            switch pathFilter {
            case .all: break
            case .direct:
                if conn.path.lowercased() != "direct" && conn.outbound.lowercased() != "direct" { return false }
            case .proxy:
                if conn.path.lowercased() == "direct" || conn.outbound.lowercased() == "direct" { return false }
            }
            guard !q.isEmpty else { return true }
            return conn.protocolName.lowercased().contains(q)
                || conn.path.lowercased().contains(q)
                || conn.outbound.lowercased().contains(q)
                || conn.outboundDisplayTitle.lowercased().contains(q)
                || conn.inbound.lowercased().contains(q)
                || conn.target.lowercased().contains(q)
                || conn.processPath.lowercased().contains(q)
                || String(conn.destinationPort).contains(q)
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
        VStack(alignment: .leading, spacing: 10) {
            filterToolbar
            summaryHeader(aggregates: aggregates)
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
                        onDismiss: {
                            selectedRowID = nil
                            onDismissDetail()
                        }
                    )
                    .padding()
                }
                .inspectorColumnWidth(min: 260, ideal: 310, max: 420)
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
                            onDismiss: nil
                        )
                        .padding()
                    }
                    .navigationTitle("连接 #\(detail.id)")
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
            "确认断开全部 \(connections.count) 个活跃连接？",
            isPresented: $showCloseAllConfirm,
            titleVisibility: .visible
        ) {
            Button("断开全部", role: .destructive, action: onCloseAll)
            Button("取消", role: .cancel) {}
        }
        .onAppear {
            consumePendingSearchFocusIfNeeded()
        }
        .onChange(of: focusSearchTrigger) { _, _ in
            consumePendingSearchFocusIfNeeded()
        }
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
    private var filterToolbar: some View {
        if isCompactLayout {
            VStack(alignment: .leading, spacing: 8) {
                searchField
                HStack(spacing: 8) {
                    pathPicker
                    disconnectAllButton
                    refreshButton
                }
            }
        } else {
            HStack(spacing: 8) {
                searchField
                pathPicker
                    .frame(minWidth: 150, idealWidth: 170, maxWidth: 210)
                disconnectAllButton
                refreshButton
            }
        }
    }

    private var searchField: some View {
        TextField("搜索连接…", text: $filterText)
            .textFieldStyle(.roundedBorder)
            .focused($isFilterFocused)
            .accessibilityLabel("搜索连接")
    }

    private var pathPicker: some View {
        Picker("转发方式", selection: $pathFilter) {
            ForEach(PathFilter.allCases) { f in
                Text(f.rawValue).tag(f)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    private var disconnectAllButton: some View {
        Button("断开全部", role: .destructive) {
            showCloseAllConfirm = true
        }
        .disabled(connections.isEmpty)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private var refreshButton: some View {
        Button(action: onRefresh) {
            Label("刷新", systemImage: "arrow.clockwise")
        }
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private func summaryHeader(aggregates: ConnectionAggregates) -> some View {
        HStack(spacing: 12) {
            Text("连接数 \(aggregates.filtered.count) / \(connections.count)")
                .font(.caption.weight(.medium).monospacedDigit())
            Spacer(minLength: 6)
            LiveRateLabel(text: NexusByteFormat.bytes(aggregates.totalUpload), systemImage: "arrow.up", tint: .secondary)
            LiveRateLabel(text: NexusByteFormat.bytes(aggregates.totalDownload), systemImage: "arrow.down", tint: .secondary)
        }
        .padding(.horizontal, 4)
    }

    @ViewBuilder
    private func mainContent(aggregates: ConnectionAggregates) -> some View {
        if connections.isEmpty {
            ContentUnavailableView {
                Label("暂无活跃连接", systemImage: "network")
            } actions: {
                Button("刷新", action: onRefresh)
                    .buttonStyle(NexusProminentButtonStyle())
            }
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
        } else {
            #if os(macOS)
            macConnectionsTable(filtered: aggregates.filtered, maxBytes: aggregates.maxTotalBytes)
            #else
            mobileConnectionsList(filtered: aggregates.filtered, maxBytes: aggregates.maxTotalBytes)
            #endif
        }
    }

    #if os(macOS)
    private func macConnectionsTable(filtered: [ActiveConnectionSnapshot], maxBytes: UInt64) -> some View {
        let sorted = filtered.sorted(using: sortOrder)
        return Table(sorted, selection: $selectedRowID, sortOrder: $sortOrder) {
            TableColumn("目标", value: \.target) { conn in
                let label = conn.target.isEmpty ? ":\(conn.destinationPort)" : conn.target
                Text(label)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(label)
            }
            .width(min: 150, ideal: 240)

            TableColumn("出站", value: \.outboundDisplayTitle) { conn in
                ConnectionOutboundCapsule(conn: conn)
            }
            .width(min: 84, ideal: 118)

            TableColumn("协议", value: \.protocolName) { conn in
                Text(conn.protocolName)
                    .font(.caption.monospaced())
                    .lineLimit(1)
            }
            .width(min: 54, ideal: 68)

            TableColumn("上传", value: \.uploadBytes) { conn in
                Text(NexusByteFormat.bytes(conn.uploadBytes))
                    .font(.caption.monospacedDigit())
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .width(min: 72, ideal: 86)

            TableColumn("下载", value: \.downloadBytes) { conn in
                VStack(alignment: .trailing, spacing: 3) {
                    Text(NexusByteFormat.bytes(conn.downloadBytes))
                        .font(.caption.monospacedDigit())
                        .frame(maxWidth: .infinity, alignment: .trailing)
                    TrafficShareMicroBar(
                        uploadBytes: conn.uploadBytes,
                        downloadBytes: conn.downloadBytes,
                        maxTotalBytes: maxBytes
                    )
                }
            }
            .width(min: 84, ideal: 102)

            TableColumn("时长", value: \.durationMs) { conn in
                Text("\(conn.durationMs) ms")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .width(min: 64, ideal: 78)
        }
        .contextMenu(forSelectionType: ActiveConnectionSnapshot.ID.self) { ids in
            if let first = ids.first {
                Button("查看详情") { triggerInspect(first) }
                if let onDiagnoseDomain,
                   let match = connections.first(where: { $0.id == first }),
                   !match.target.isEmpty {
                    Button("诊断域名") { onDiagnoseDomain(match.target) }
                }
                Button("断开连接", role: .destructive) {
                    for id in ids { onClose(id) }
                }
            }
        }
    }
    #endif

    #if !os(macOS)
    private func mobileConnectionsList(filtered: [ActiveConnectionSnapshot], maxBytes: UInt64) -> some View {
        List(filtered) { conn in
            Button {
                triggerInspect(conn.id)
            } label: {
                ConnectionRowView(conn: conn, maxTotalBytes: maxBytes)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button("断开", role: .destructive) { onClose(conn.id) }
            }
            .contextMenu {
                Button("查看详情") { triggerInspect(conn.id) }
                if let onDiagnoseDomain, !conn.target.isEmpty {
                    Button("诊断域名") { onDiagnoseDomain(conn.target) }
                }
                Button("断开连接", role: .destructive) { onClose(conn.id) }
            }
        }
        .scrollContentBackground(.hidden)
    }
    #endif
}
#endif
