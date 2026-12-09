#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Formats ring-buffer log entries as plain-text snapshot lines for clipboard or file export.
public func formatLogsSnapshot(_ entries: [LogRingEntry]) -> String {
    entries.map { "#\($0.seq) [\($0.level)] (\($0.domain)) \($0.message)" }.joined(separator: "\n")
}

/// FlClash Material You Bento live streaming & ring-buffer log viewer:
/// - Clean `22pt` Bento filter bar (search pill, module/level menus, severity pills, follow toggle)
/// - `26pt` Bento log container hosting `14pt` tonal log row cards with `ERR`/`WRN`/`INF`/`DBG`/`TRC` capsule pills
/// - Zero left edge vertical bars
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
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private static let tailSentinelID = "__nexus_logs_tail_sentinel__"
    private let levelFilters = ["all", "error", "warn", "info", "debug", "trace"]
    private let coreLevels = ["off", "fatal", "error", "warn", "info", "debug", "trace"]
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
            if selectedLevelFilter != "all" && !LogSeverityFormatting.matchesFilter(entry.level, filter: selectedLevelFilter) {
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
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 10) {
                toolbarRow(visible: visible)
                levelPillsRow(visible: visible)
            }
            .bentoCard(padding: 14, cornerRadius: NexusCornerRadius.modeBar)

            logListContainer(visible: visible)
        }
        .padding()
        .task { await onRefresh() }
        .task(id: copiedFeedback) {
            guard copiedFeedback else { return }
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            copiedFeedback = false
        }
        .onAppear { consumePendingSearchFocusIfNeeded() }
        .onDisappear {
            tailDisappearCheckTask?.cancel()
            tailDisappearCheckTask = nil
        }
        .onChange(of: focusSearchTrigger) { _, _ in consumePendingSearchFocusIfNeeded() }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch {
            isSearchFocused = true
            onConsumeSearchFocus()
        }
    }

    @ViewBuilder
    private func toolbarRow(visible: [LogRingEntry]) -> some View {
        if isCompactLayout {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    NexusBentoSearchField("搜索日志…", text: $logSearch, accessibilityLabel: "搜索日志", focus: $isSearchFocused)
                    overflowMenu(visible: visible)
                }
                HStack(spacing: 8) {
                    domainMenuPill
                    coreLevelMenuPill
                    Spacer(minLength: 4)
                    pauseButton
                }
            }
        } else {
            HStack(spacing: 8) {
                NexusBentoSearchField("搜索日志…", text: $logSearch, accessibilityLabel: "搜索日志", focus: $isSearchFocused)
                domainMenuPill
                coreLevelMenuPill
                pauseButton
                NexusCircleIconButton(systemImage: "arrow.clockwise", tint: theme.secondaryInk, fill: theme.wellSurface, tooltip: "刷新日志") {
                    Task { await onRefresh() }
                }
                NexusCircleIconButton(
                    systemImage: copiedFeedback ? "checkmark" : "doc.on.doc",
                    tint: copiedFeedback ? theme.signalEmerald : theme.secondaryInk,
                    fill: copiedFeedback ? theme.signalEmerald.opacity(theme.pillFillOpacity) : theme.wellSurface,
                    tooltip: copiedFeedback ? "已复制" : "复制日志",
                    isDisabled: visible.isEmpty
                ) {
                    NexusByteFormat.copyToClipboard(formatLogsSnapshot(visible))
                    copiedFeedback = true
                }
                if let onExport {
                    NexusCircleIconButton(
                        systemImage: "square.and.arrow.up",
                        tint: theme.secondaryInk,
                        fill: theme.wellSurface,
                        tooltip: "导出日志",
                        isDisabled: visible.isEmpty
                    ) {
                        onExport(formatLogsSnapshot(visible))
                    }
                }
                NexusCircleIconButton(
                    systemImage: "trash",
                    tint: logs.isEmpty ? theme.secondaryInk : theme.danger,
                    fill: logs.isEmpty ? theme.wellSurface : theme.danger.opacity(theme.pillFillOpacity),
                    tooltip: "清空日志",
                    role: .destructive,
                    isDisabled: logs.isEmpty,
                    action: onClear
                )
            }
        }
    }

    private var domainMenuPill: some View {
        Menu {
            ForEach(domains, id: \.self) { dom in
                Button { logDomainFilter = dom } label: {
                    if logDomainFilter == dom {
                        Label(dom == "all" ? "全部模块" : dom, systemImage: "checkmark")
                    } else {
                        Text(dom == "all" ? "全部模块" : dom)
                    }
                }
            }
        } label: {
            menuPillLabel(
                title: logDomainFilter == "all" ? "模块" : logDomainFilter,
                highlighted: logDomainFilter != "all"
            )
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
        .nexusTooltip("按模块筛选")
        .accessibilityLabel("模块筛选：\(logDomainFilter == "all" ? "全部" : logDomainFilter)")
    }

    private var coreLevelMenuPill: some View {
        let currentShort = LogSeverityFormatting.shortBadge(logLevel)
        return Menu {
            ForEach(coreLevels, id: \.self) { level in
                Button { onApplyLevel(level) } label: {
                    if logLevel.lowercased() == level {
                        Label(LogSeverityFormatting.shortBadge(level), systemImage: "checkmark")
                    } else {
                        Text(LogSeverityFormatting.shortBadge(level))
                    }
                }
            }
        } label: {
            menuPillLabel(title: "级别 \(currentShort)", highlighted: false)
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
        .nexusTooltip("核心日志级别")
        .accessibilityLabel("日志级别 \(currentShort)")
    }

    private func menuPillLabel(title: String, highlighted: Bool) -> some View {
        HStack(spacing: 5) {
            Text(title)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
            Image(systemName: "chevron.down")
                .font(.system(size: 9, weight: .bold))
        }
        .foregroundStyle(highlighted ? theme.accentText : theme.secondaryInk)
        .padding(.horizontal, 11)
        .padding(.vertical, 7)
        .background(
            highlighted ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.wellSurface,
            in: Capsule()
        )
        #if os(iOS)
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        #endif
    }

    @ViewBuilder
    private var pauseButton: some View {
        if let onTogglePause {
            Button(action: onTogglePause) {
                HStack(spacing: 4) {
                    Image(systemName: isPaused ? "play.fill" : "pause.fill")
                        .font(.caption2.weight(.bold))
                    Text(isPaused ? "继续" : "暂停")
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(isPaused ? theme.accentFillInk : theme.secondaryInk)
                .padding(.horizontal, 11)
                .padding(.vertical, 7)
                .background(isPaused ? theme.accentFill : theme.wellSurface, in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
            .accessibilityHint(isPaused ? "恢复日志滚动" : "暂停日志滚动")
        }
    }

    private func overflowMenu(visible: [LogRingEntry]) -> some View {
        Menu {
            Button { Task { await onRefresh() } } label: { Label("刷新", systemImage: "arrow.clockwise") }
            Button {
                NexusByteFormat.copyToClipboard(formatLogsSnapshot(visible))
                copiedFeedback = true
            } label: {
                Label(copiedFeedback ? "已复制" : "复制", systemImage: "doc.on.doc")
            }
            .disabled(visible.isEmpty)
            if let onExport {
                Button("导出") { onExport(formatLogsSnapshot(visible)) }
                    .disabled(visible.isEmpty)
            }
            Divider()
            Button("清空", role: .destructive, action: onClear).disabled(logs.isEmpty)
        } label: {
            Image(systemName: "ellipsis")
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
                .frame(width: 34, height: 34)
                .background(theme.wellSurface, in: Circle())
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #endif
        }
        .accessibilityLabel("更多日志操作")
    }

    private func levelPillsRow(visible: [LogRingEntry]) -> some View {
        HStack(spacing: 8) {
            StatusBadgeView(isOnline: isStreaming && !isPaused, label: isPaused ? "已暂停" : "实时流")
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    ForEach(levelFilters, id: \.self) { level in
                        let active = selectedLevelFilter == level
                        let pillTint = level == "all" ? theme.accentText : theme.logLevelColor(level)
                        Button { selectedLevelFilter = level } label: {
                            Text(LogSeverityFormatting.shortBadge(level))
                                .font(.caption2.weight(.bold).monospaced())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(active ? pillTint.opacity(theme.pillFillOpacity) : theme.wellSurface, in: Capsule())
                                .overlay(Capsule().strokeBorder(active ? pillTint.opacity(0.45) : Color.clear, lineWidth: 1))
                                .foregroundStyle(active ? pillTint : theme.secondaryInk)
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityAddTraits(active ? .isSelected : [])
                    }
                    Button {
                        autoFollow.toggle()
                        if autoFollow { jumpToBottomTrigger &+= 1 }
                    } label: {
                        Label("跟随", systemImage: autoFollow ? "arrow.down.circle.fill" : "arrow.down.circle")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(autoFollow ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.wellSurface, in: Capsule())
                            .foregroundStyle(autoFollow ? theme.accentText : theme.secondaryInk)
                    }
                    .buttonStyle(NexusPillButtonStyle())
                    .accessibilityAddTraits(autoFollow ? .isSelected : [])

                    if !visible.isEmpty && (!autoFollow || !isTailVisible) {
                        Button {
                            autoFollow = true
                            jumpToBottomTrigger &+= 1
                        } label: {
                            Label("最新", systemImage: "arrow.down.to.line")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(theme.accentFill, in: Capsule())
                                .foregroundStyle(theme.accentFillInk)
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityLabel("滚动到最新日志")
                    }
                }
            }
            .scrollIndicators(.hidden)
            NexusCapsuleBadge("\(visible.count)", tint: theme.secondaryInk, fill: theme.wellSurface)
        }
    }

    @ViewBuilder
    private func logListContainer(visible: [LogRingEntry]) -> some View {
        if logs.isEmpty {
            ContentUnavailableView {
                Label("暂无日志", systemImage: "text.alignleft")
            } actions: {
                Button("刷新") { Task { await onRefresh() } }
                    .buttonStyle(NexusProminentButtonStyle())
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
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
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
        } else {
            VStack(spacing: 0) {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(visible) { entry in
                                LogRowCard(entry: entry)
                                    .contextMenu {
                                        Button("复制此条") {
                                            NexusByteFormat.copyToClipboard(formatLogsSnapshot([entry]))
                                        }
                                    }
                            }
                            Color.clear
                                .frame(height: 1)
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
                                        if !isTailVisible { autoFollow = false }
                                    }
                                }
                        }
                    }
                    .onAppear { if autoFollow { proxy.scrollTo(Self.tailSentinelID, anchor: .bottom) } }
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

                // Calm Ring-Buffer Status Footer
                HStack(spacing: 8) {
                    Circle()
                        .fill(isPaused ? theme.warning : (isStreaming ? theme.signalEmerald : theme.secondaryInk))
                        .frame(width: 6, height: 6)
                    Text(isPaused ? "流已暂停" : (isStreaming ? "实时日志流已连接" : "本地缓冲"))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                    Spacer(minLength: 4)
                    Text("\(autoFollow ? "自动跟随" : "已锁定位置") · \(visible.count) 条记录")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
                .background(theme.wellSurface)
                .overlay(alignment: .top) {
                    Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 0, cornerRadius: NexusCornerRadius.bento)
        }
    }
}
#endif
