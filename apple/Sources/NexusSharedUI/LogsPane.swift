#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Formats ring-buffer log entries as plain-text snapshot lines for clipboard or file export.
public func formatLogsSnapshot(_ entries: [LogRingEntry]) -> String {
    entries.map { "#\($0.seq) [\($0.level)] (\($0.domain)) \($0.message)" }.joined(separator: "\n")
}

/// Cross-platform (macOS + iOS/iPadOS) live streaming & ring-buffer log viewer with
/// tactile level pills, stable non-flipping search toolbar, explicit auto-follow toggle, copy, and export.
public struct LogsPane: View {
    public let logs: [LogRingEntry]
    @Binding public var logLevel: String
    @Binding public var logDomainFilter: String
    @Binding public var logSearch: String
    public let isStreaming: Bool
    public let isPaused: Bool
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onApplyLevel: (String) -> Void
    public let onRefresh: @MainActor () async -> Void
    public let onClear: () -> Void
    public let onTogglePause: (() -> Void)?
    public let onExport: ((String) -> Void)?

    @State private var selectedLevelFilter: String = "all"
    @State private var copiedFeedback: Bool = false
    @State private var autoFollow: Bool = true
    @State private var isTailVisible: Bool = true
    @State private var jumpToBottomTrigger: Int = 0
    @State private var tailDisappearCheckTask: Task<Void, Never>?
    @FocusState private var isSearchFocused: Bool
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .body) private var pickerWidth: CGFloat = 104
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private static let tailSentinelID = "__nexus_logs_tail_sentinel__"
    private let levelFilters = ["all", "error", "warn", "info", "debug", "trace"]
    private let domains = ["all", "core", "proxy", "route", "dns", "tun", "net", "tls", "quic", "state", "control"]

    public init(
        logs: [LogRingEntry],
        logLevel: Binding<String>,
        logDomainFilter: Binding<String>,
        logSearch: Binding<String>,
        isStreaming: Bool = false,
        isPaused: Bool = false,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onApplyLevel: @escaping (String) -> Void,
        onRefresh: @escaping @MainActor () async -> Void,
        onClear: @escaping () -> Void,
        onTogglePause: (() -> Void)? = nil,
        onExport: ((String) -> Void)? = nil
    ) {
        self.logs = logs
        self._logLevel = logLevel
        self._logDomainFilter = logDomainFilter
        self._logSearch = logSearch
        self.isStreaming = isStreaming
        self.isPaused = isPaused
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onApplyLevel = onApplyLevel
        self.onRefresh = onRefresh
        self.onClear = onClear
        self.onTogglePause = onTogglePause
        self.onExport = onExport
    }

    private func computeVisibleLogs() -> [LogRingEntry] {
        let q = logSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return logs.filter { entry in
            if selectedLevelFilter != "all" && entry.level.lowercased() != selectedLevelFilter {
                return false
            }
            if logDomainFilter != "all" && !logDomainFilter.isEmpty && entry.domain.lowercased() != logDomainFilter.lowercased() {
                return false
            }
            guard !q.isEmpty else { return true }
            return entry.message.lowercased().contains(q) || entry.domain.lowercased().contains(q)
        }
    }

    private var hasActiveFilters: Bool {
        selectedLevelFilter != "all"
            || (logDomainFilter != "all" && !logDomainFilter.isEmpty)
            || !logSearch.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var isCompactLayout: Bool {
        #if os(iOS)
        return sizeClass == .compact
        #else
        return false
        #endif
    }

    public var body: some View {
        let visible = computeVisibleLogs()
        VStack(alignment: .leading, spacing: 10) {
            toolbarRow(visible: visible)
            levelPillsRow(visible: visible)
            logListContent(visible: visible)
        }
        .padding()
        .task { await onRefresh() }
        .task(id: copiedFeedback) {
            guard copiedFeedback else { return }
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            copiedFeedback = false
        }
        .onAppear {
            consumePendingSearchFocusIfNeeded()
        }
        .onDisappear {
            tailDisappearCheckTask?.cancel()
            tailDisappearCheckTask = nil
        }
        .onChange(of: focusSearchTrigger) { _, _ in
            consumePendingSearchFocusIfNeeded()
        }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch {
            isSearchFocused = true
            onConsumeSearchFocus()
        }
    }

    @ViewBuilder
    private func logListContent(visible: [LogRingEntry]) -> some View {
        if logs.isEmpty {
            ContentUnavailableView {
                Label("暂无日志", systemImage: "text.alignleft")
            } actions: {
                Button("刷新") { Task { await onRefresh() } }
                    .buttonStyle(NexusProminentButtonStyle())
            }
        } else if visible.isEmpty {
            let trimmed = logSearch.trimmingCharacters(in: .whitespacesAndNewlines)
            ContentUnavailableView {
                Label(
                    trimmed.isEmpty ? "无匹配日志" : "未找到“\(trimmed)”",
                    systemImage: trimmed.isEmpty ? "line.3.horizontal.decrease.circle" : "magnifyingglass"
                )
            } actions: {
                if hasActiveFilters {
                    Button("重置筛选") {
                        logSearch = ""
                        selectedLevelFilter = "all"
                        logDomainFilter = "all"
                    }
                    .buttonStyle(.bordered)
                }
            }
        } else {
            ScrollViewReader { proxy in
                List {
                    ForEach(visible) { entry in
                        LogRowView(entry: entry)
                            .contextMenu {
                                Button("复制此条日志") {
                                    NexusByteFormat.copyToClipboard(formatLogsSnapshot([entry]))
                                }
                            }
                    }
                    Color.clear
                        .frame(height: 1)
                        .listRowInsets(EdgeInsets())
                        .listRowSeparator(.hidden)
                        .listRowBackground(Color.clear)
                        .id(Self.tailSentinelID)
                        .onAppear {
                            tailDisappearCheckTask?.cancel()
                            tailDisappearCheckTask = nil
                            isTailVisible = true
                        }
                        .onDisappear {
                            isTailVisible = false
                            guard autoFollow else { return }
                            tailDisappearCheckTask?.cancel()
                            tailDisappearCheckTask = Task { @MainActor in
                                try? await Task.sleep(for: .milliseconds(120))
                                guard !Task.isCancelled else { return }
                                if !isTailVisible {
                                    autoFollow = false
                                }
                            }
                        }
                }
                .scrollContentBackground(.hidden)
                .onAppear {
                    if autoFollow {
                        proxy.scrollTo(Self.tailSentinelID, anchor: .bottom)
                    }
                }
                .onDisappear {
                    tailDisappearCheckTask?.cancel()
                    tailDisappearCheckTask = nil
                }
                .onChange(of: visible.last?.id) { _, lastID in
                    if autoFollow && !isPaused && lastID != nil {
                        proxy.scrollTo(Self.tailSentinelID, anchor: .bottom)
                    }
                }
                .onChange(of: jumpToBottomTrigger) { _, _ in
                    proxy.scrollTo(Self.tailSentinelID, anchor: .bottom)
                }
            }
        }
    }

    @ViewBuilder
    private func toolbarRow(visible: [LogRingEntry]) -> some View {
        if isCompactLayout {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    searchField
                    overflowMenu(visible: visible)
                }
                HStack(spacing: 8) {
                    domainPicker
                    coreLevelPicker
                    Spacer(minLength: 4)
                    pauseButton
                }
            }
        } else {
            HStack(spacing: 8) {
                searchField
                domainPicker
                    .frame(minWidth: pickerWidth, maxWidth: pickerWidth + 24)
                coreLevelPicker
                    .frame(minWidth: pickerWidth, maxWidth: pickerWidth + 24)
                pauseButton
                refreshButton
                copyButton(visible: visible)
                exportButton(visible: visible)
                clearButton
            }
        }
    }

    private var searchField: some View {
        TextField("搜索日志关键字…", text: $logSearch)
            .textFieldStyle(.roundedBorder)
            .focused($isSearchFocused)
            .accessibilityLabel("搜索日志")
    }

    private var domainPicker: some View {
        Picker("模块", selection: $logDomainFilter) {
            ForEach(domains, id: \.self) { dom in
                Text(domainDisplayLabel(dom)).tag(dom)
            }
        }
    }

    private var coreLevelPicker: some View {
        Picker("采集级别", selection: Binding(
            get: { logLevel },
            set: { level in onApplyLevel(level) }
        )) {
            ForEach(["error", "warn", "info", "debug", "trace"], id: \.self) { level in
                Text(levelDisplayLabel(level)).tag(level)
            }
        }
        .nexusTooltip("内核日志采集级别")
        .accessibilityLabel("内核日志采集级别")
    }

    private func levelDisplayLabel(_ level: String) -> String {
        level == "all" ? "全部" : level.uppercased()
    }

    private func domainDisplayLabel(_ domain: String) -> String {
        domain == "all" ? "全部" : domain
    }

    @ViewBuilder
    private var pauseButton: some View {
        if let onTogglePause {
            Button(action: onTogglePause) {
                Label(isPaused ? "继续" : "暂停", systemImage: isPaused ? "play.fill" : "pause.fill")
            }
            .buttonStyle(.bordered)
            .accessibilityHint(isPaused ? "恢复日志滚动" : "暂停日志滚动")
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
        }
    }

    private var refreshButton: some View {
        Button {
            Task { await onRefresh() }
        } label: {
            Label("刷新", systemImage: "arrow.clockwise")
        }
    }

    private func copyButton(visible: [LogRingEntry]) -> some View {
        Button {
            NexusByteFormat.copyToClipboard(formatLogsSnapshot(visible))
            copiedFeedback = true
        } label: {
            Label(copiedFeedback ? "已复制" : "复制", systemImage: "doc.on.doc")
        }
        .disabled(visible.isEmpty)
    }

    @ViewBuilder
    private func exportButton(visible: [LogRingEntry]) -> some View {
        if let onExport {
            Button("导出") { onExport(formatLogsSnapshot(visible)) }
                .disabled(visible.isEmpty)
        }
    }

    private var clearButton: some View {
        Button("清空", role: .destructive, action: onClear)
            .disabled(logs.isEmpty)
    }

    private func overflowMenu(visible: [LogRingEntry]) -> some View {
        Menu {
            Button {
                Task { await onRefresh() }
            } label: {
                Label("刷新", systemImage: "arrow.clockwise")
            }
            Button {
                NexusByteFormat.copyToClipboard(formatLogsSnapshot(visible))
                copiedFeedback = true
            } label: {
                Label(copiedFeedback ? "已复制" : "复制日志", systemImage: "doc.on.doc")
            }
            .disabled(visible.isEmpty)
            if let onExport {
                Button("导出日志") { onExport(formatLogsSnapshot(visible)) }
                    .disabled(visible.isEmpty)
            }
            Divider()
            Button("清空日志", role: .destructive, action: onClear)
                .disabled(logs.isEmpty)
        } label: {
            Image(systemName: "ellipsis.circle")
                .font(.title3)
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #endif
        }
        .accessibilityLabel("更多日志操作")
    }

    private func levelPillsRow(visible: [LogRingEntry]) -> some View {
        HStack(spacing: 8) {
            StatusBadgeView(isOnline: isStreaming && !isPaused, label: isPaused ? "已暂停" : "已连接")
            Text("显示")
                .font(.caption2)
                .foregroundStyle(.secondary)
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    ForEach(levelFilters, id: \.self) { level in
                        let active = selectedLevelFilter == level
                        let pillTint = level == "all" ? theme.accentText : theme.logLevelColor(level)
                        Button {
                            selectedLevelFilter = level
                        } label: {
                            Text(levelDisplayLabel(level))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 9)
                                .padding(.vertical, 4)
                                .background(
                                    active ? pillTint.opacity(theme.pillFillOpacity) : theme.wellSurface,
                                    in: Capsule()
                                )
                                .foregroundStyle(active ? pillTint : .secondary)
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityAddTraits(active ? .isSelected : [])
                    }
                    Button {
                        autoFollow.toggle()
                        if autoFollow { jumpToBottomTrigger &+= 1 }
                    } label: {
                        Label("自动跟随", systemImage: autoFollow ? "arrow.down.circle.fill" : "arrow.down.circle")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(
                                autoFollow ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.wellSurface,
                                in: Capsule()
                            )
                            .foregroundStyle(autoFollow ? theme.accentText : .secondary)
                    }
                    .buttonStyle(NexusPillButtonStyle())
                    .accessibilityAddTraits(autoFollow ? .isSelected : [])
                    if !visible.isEmpty && (!autoFollow || !isTailVisible) {
                        Button {
                            autoFollow = true
                            jumpToBottomTrigger &+= 1
                        } label: {
                            Label("跳至最新", systemImage: "arrow.down.to.line")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                                .foregroundStyle(theme.accentText)
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityLabel("滚动到最新日志")
                    }
                }
            }
            .scrollIndicators(.hidden)
            Text("\(visible.count) 条")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }
}

private struct LogRowView: View {
    let entry: LogRingEntry
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .caption2) private var seqWidth: CGFloat = 44
    @ScaledMetric(relativeTo: .caption2) private var levelWidth: CGFloat = 48
    @ScaledMetric(relativeTo: .caption) private var domainWidth: CGFloat = 56

    private var railColor: Color {
        switch entry.level.lowercased() {
        case "error", "fatal": return theme.danger
        case "warn", "warning": return theme.warning
        case "info": return theme.rxLine
        case "debug": return theme.txLine
        default: return .clear
        }
    }

    var body: some View {
        let tint = theme.logLevelColor(entry.level)
        HStack(alignment: .top, spacing: 8) {
            Text("#\(entry.seq)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
                .frame(minWidth: seqWidth, alignment: .trailing)
            Text(entry.level.uppercased())
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(tint)
                .frame(minWidth: levelWidth, alignment: .leading)
            Text(entry.domain)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .frame(minWidth: domainWidth, alignment: .leading)
            Text(entry.message)
                .font(.caption.monospaced())
                .textSelection(.enabled)
        }
        .padding(.leading, 8)
        .overlay(alignment: .leading) {
            if railColor != .clear {
                RoundedRectangle(cornerRadius: 1)
                    .fill(railColor)
                    .frame(width: 2)
                    .accessibilityHidden(true)
            }
        }
    }
}
#endif
