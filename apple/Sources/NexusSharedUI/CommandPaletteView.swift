#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Typed quick action exposed inside `CommandPaletteView`.
public struct CommandPaletteAction: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let systemImage: String
    public let shortcutHint: String

    public init(id: String, title: String, subtitle: String, systemImage: String, shortcutHint: String = "") {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.shortcutHint = shortcutHint
    }
}

/// Global `⌘K` Command & Inline Domain Diagnostic Palette.
/// 0ms instant open/filter, fuzzy node switch, `>` quick commands, and cancellation-safe inline
/// `DomainRouteExplainer` + live DNS probe.
public struct CommandPaletteView: View {
    public let initialQuery: String
    public let isRunning: Bool
    public let outboundMode: String
    public let groups: [OutboundGroupSnapshot]
    public let rules: [RuleMetric]
    public let quickActions: [CommandPaletteAction]
    public let fakeIpV4Pool: String
    public let fakeIpV6Pool: String
    public let onSelectNode: (String, String) -> Void
    public let onRunAction: (String) -> Void
    public let onQueryDns: @MainActor (String) async -> Result<DnsQueryResponse, Error>
    public let onFlushFakeIp: () -> Void
    public let onCreateRule: ((String) -> Void)?
    public let onDismiss: () -> Void

    @State private var query: String
    @State private var highlightedIndex: Int = 0
    @State private var liveDnsResult: DnsQueryResponse?
    @State private var liveDnsError: String?
    @State private var isQueryingDns: Bool = false
    @State private var manualDnsTrigger: Int = 0
    @State private var lastManualDnsDomain: String?
    @FocusState private var isQueryFocused: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private enum PaletteEntry: Identifiable, Equatable {
        case node(groupTag: String, groupTitle: String, member: OutboundMemberSnapshot, isActive: Bool, canSelect: Bool)
        case action(CommandPaletteAction)

        var id: String {
            switch self {
            case .node(let groupTag, _, let member, _, _): return "node:\(groupTag):\(member.name)"
            case .action(let action): return "action:\(action.id)"
            }
        }
    }

    public init(
        initialQuery: String = "",
        isRunning: Bool,
        outboundMode: String,
        groups: [OutboundGroupSnapshot],
        rules: [RuleMetric],
        quickActions: [CommandPaletteAction],
        fakeIpV4Pool: String = "198.18.0.0/15",
        fakeIpV6Pool: String = "fc00::/7",
        onSelectNode: @escaping (String, String) -> Void,
        onRunAction: @escaping (String) -> Void,
        onQueryDns: @escaping @MainActor (String) async -> Result<DnsQueryResponse, Error>,
        onFlushFakeIp: @escaping () -> Void,
        onCreateRule: ((String) -> Void)? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self.initialQuery = initialQuery
        self.isRunning = isRunning
        self.outboundMode = outboundMode
        self.groups = groups
        self.rules = rules
        self.quickActions = quickActions
        self.fakeIpV4Pool = fakeIpV4Pool
        self.fakeIpV6Pool = fakeIpV6Pool
        self.onSelectNode = onSelectNode
        self.onRunAction = onRunAction
        self.onQueryDns = onQueryDns
        self.onFlushFakeIp = onFlushFakeIp
        self.onCreateRule = onCreateRule
        self.onDismiss = onDismiss
        self._query = State(initialValue: initialQuery)
    }

    private var trimmedQuery: String {
        query.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var isCommandOnlyMode: Bool {
        trimmedQuery.hasPrefix(">")
    }

    private var normalizedDomain: String? {
        guard DomainRouteExplainer.looksLikeDomainQuery(trimmedQuery) else { return nil }
        return DomainRouteExplainer.normalizeHost(trimmedQuery)
    }

    private var domainExplanation: DomainRouteExplanation? {
        guard let host = normalizedDomain else { return nil }
        return DomainRouteExplainer.explain(
            domain: host,
            outboundMode: outboundMode,
            rules: rules,
            groups: groups
        )
    }

    private var filteredEntries: [PaletteEntry] {
        let q = isCommandOnlyMode
            ? String(trimmedQuery.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            : trimmedQuery.lowercased()

        var entries: [PaletteEntry] = []

        if !isCommandOnlyMode {
            for group in groups {
                let groupTitle = NexusDisplayCopy.groupDisplayTitle(group)
                for member in group.members {
                    let memberTitle = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
                    if q.isEmpty
                        || memberTitle.lowercased().contains(q)
                        || member.displayTitle.lowercased().contains(q)
                        || member.name.lowercased().contains(q)
                        || groupTitle.lowercased().contains(q)
                        || group.tag.lowercased().contains(q) {
                        entries.append(.node(
                            groupTag: group.tag,
                            groupTitle: groupTitle,
                            member: member,
                            isActive: member.name == group.active,
                            canSelect: group.supportsManualSelection
                        ))
                    }
                    if q.isEmpty && entries.count >= 6 { break }
                }
                if q.isEmpty && entries.count >= 6 { break }
            }
        }

        for action in quickActions {
            if q.isEmpty
                || action.title.lowercased().contains(q)
                || action.subtitle.lowercased().contains(q)
                || action.id.lowercased().contains(q) {
                entries.append(.action(action))
            }
        }
        return entries
    }

    public var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 10) {
                searchHeader
                if let explanation = domainExplanation {
                    CommandPaletteDiagnosticCard(
                        explanation: explanation,
                        groups: groups,
                        isRunning: isRunning,
                        isQueryingDns: isQueryingDns,
                        liveDnsResult: liveDnsResult,
                        liveDnsError: liveDnsError,
                        fakeIpV4Pool: fakeIpV4Pool,
                        fakeIpV6Pool: fakeIpV6Pool,
                        onProbeDns: { triggerManualDnsProbe() },
                        onFlushFakeIp: onFlushFakeIp,
                        onCreateRule: onCreateRule
                    )
                }
                resultsList
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(theme.canvasBackground)
            .navigationTitle("命令")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                        .keyboardShortcut(.cancelAction)
                }
            }
            .onAppear {
                isQueryFocused = true
            }
            .onChange(of: trimmedQuery) { _, _ in
                highlightedIndex = 0
                if normalizedDomain == nil {
                    liveDnsResult = nil
                    liveDnsError = nil
                    isQueryingDns = false
                }
            }
            .task(id: "\(normalizedDomain ?? "")#\(manualDnsTrigger)") {
                guard let host = normalizedDomain else { return }
                liveDnsResult = nil
                liveDnsError = nil
                guard isRunning else { return }
                let isManualForHost = manualDnsTrigger > 0 && lastManualDnsDomain == host
                if !isManualForHost {
                    try? await Task.sleep(for: .milliseconds(200))
                    guard !Task.isCancelled else { return }
                }
                isQueryingDns = true
                defer { isQueryingDns = false }
                let result = await onQueryDns(host)
                guard !Task.isCancelled else { return }
                switch result {
                case .success(let resp):
                    liveDnsResult = resp
                    liveDnsError = nil
                case .failure(let err):
                    liveDnsResult = nil
                    liveDnsError = NexusDisplayCopy.friendlyErrorMessage(err)
                }
            }
            .onKeyPress(.upArrow) {
                moveHighlight(by: -1)
                return .handled
            }
            .onKeyPress(.downArrow) {
                moveHighlight(by: 1)
                return .handled
            }
            .onKeyPress(.escape) {
                onDismiss()
                return .handled
            }
        }
        #if os(macOS)
        .frame(minWidth: 540, idealWidth: 600, minHeight: 420, idealHeight: 480)
        #endif
    }

    private var searchHeader: some View {
        let increased = contrast == .increased
        return HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("搜索…", text: $query)
                .textFieldStyle(.plain)
                .focused($isQueryFocused)
                .onSubmit { executePrimaryAction() }
                .accessibilityLabel("命令搜索")
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                        #if os(iOS)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("清空输入")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(theme.wellSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(increased ? theme.strongBorder : theme.hairlineBorder, lineWidth: increased ? 1.5 : 1)
        )
    }

    private struct IndexedPaletteEntry: Identifiable {
        let index: Int
        let entry: PaletteEntry
        var id: String { entry.id }
    }

    @ViewBuilder
    private var resultsList: some View {
        let entries = filteredEntries
        if entries.isEmpty && domainExplanation == nil {
            ContentUnavailableView {
                Label("无匹配", systemImage: "magnifyingglass")
            } actions: {
                Button("重置") { query = "" }
                    .buttonStyle(.bordered)
            }
        } else {
            let rows = entries.enumerated().map { IndexedPaletteEntry(index: $0.offset, entry: $0.element) }
            ScrollViewReader { proxy in
                List(rows) { row in
                    let isHighlighted = row.index == highlightedIndex
                    Button {
                        triggerEntry(row.entry)
                    } label: {
                        entryRow(row.entry, isHighlighted: isHighlighted)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            #if os(iOS)
                            .frame(minHeight: 44)
                            #endif
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .id(row.id)
                    .listRowBackground(
                        isHighlighted
                            ? theme.accentFill.opacity(0.14)
                            : Color.clear
                    )
                }
                .scrollContentBackground(.hidden)
                .onChange(of: highlightedIndex) { _, nextIdx in
                    guard nextIdx >= 0, nextIdx < rows.count else { return }
                    proxy.scrollTo(rows[nextIdx].id)
                }
            }
        }
    }

    @ViewBuilder
    private func entryRow(_ entry: PaletteEntry, isHighlighted: Bool) -> some View {
        switch entry {
        case .node(let groupTag, let groupTitle, let member, let isActive, let canSelect):
            let memberTitle = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
            let hideDefaultGroup = groups.count <= 1
                && NexusDisplayCopy.isCanonicalProxyGroup(tag: groupTag, displayName: groupTitle)
            let subtitle: String = hideDefaultGroup
                ? (canSelect ? "" : "自动")
                : (canSelect ? groupTitle : "\(groupTitle) · 自动")
            HStack(spacing: 8) {
                Image(systemName: isActive ? "checkmark.circle.fill" : "arrow.triangle.branch")
                    .foregroundStyle(isActive ? theme.signalEmerald : .secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(memberTitle)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 4)
                RttPillView(latencyMs: GroupLatencySummary.effectiveLatency(member), state: member.state)
            }
            .padding(.vertical, 2)
        case .action(let action):
            HStack(spacing: 8) {
                Image(systemName: action.systemImage)
                    .foregroundStyle(isHighlighted ? theme.accentText : .secondary)
                    .frame(width: 18)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(action.title)
                        .font(.subheadline.weight(.medium))
                    if !action.subtitle.isEmpty {
                        Text(action.subtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 4)
                if !action.shortcutHint.isEmpty {
                    Text(action.shortcutHint)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func moveHighlight(by delta: Int) {
        let count = filteredEntries.count
        guard count > 0 else { return }
        highlightedIndex = (highlightedIndex + delta + count) % count
    }

    private func triggerManualDnsProbe() {
        guard let host = normalizedDomain else { return }
        lastManualDnsDomain = host
        manualDnsTrigger &+= 1
    }

    private func executePrimaryAction() {
        if normalizedDomain != nil && filteredEntries.isEmpty {
            triggerManualDnsProbe()
            return
        }
        let entries = filteredEntries
        guard !entries.isEmpty else { return }
        let idx = min(max(0, highlightedIndex), entries.count - 1)
        triggerEntry(entries[idx])
    }

    private func triggerEntry(_ entry: PaletteEntry) {
        switch entry {
        case .node(let groupTag, _, let member, _, let canSelect):
            if canSelect { onSelectNode(groupTag, member.name) }
            onDismiss()
        case .action(let action):
            onRunAction(action.id)
            onDismiss()
        }
    }
}
#endif
