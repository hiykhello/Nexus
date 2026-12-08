#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Subtab selector for the canonical `Routing` (`路由`) tab (`Schemes | Rules | DNS`).
public enum RoutingSubtab: String, CaseIterable, Identifiable, Sendable {
    case schemes = "方案"
    case rules = "规则"
    case dns = "DNS"
    public var id: String { rawValue }
}

/// FlClash Material You Bento `Routing` (`路由`) screen hosting `Schemes | Rules | DNS`.
/// Renders normalized target titles everywhere and exposes Core-1:1 SimpleDNS settings.
public struct RulesDnsView: View {
    @Binding public var subtab: RoutingSubtab
    public let availableSubtabs: [RoutingSubtab]
    public let workspace: WorkspaceDocument
    public let rules: [RuleMetric]
    public let outboundMode: String
    public let groups: [OutboundGroupSnapshot]
    public let dnsResponse: DnsQueryResponse?
    public let dnsError: String?
    public let isQueryingDns: Bool
    public let cacheActionMessage: String?
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let pendingRuleDraftDomain: String?
    public let onConsumePendingRuleDraftDomain: () -> Void
    public let onConsumeSearchFocus: () -> Void
    public let onSelectScheme: (String) -> Void
    public let onCreateScheme: (String) -> Void
    public let onDuplicateScheme: (String) -> Void
    public let onDeleteScheme: (String) -> Void
    public let onUpdateScheme: (WorkspaceRoutingScheme) -> Void
    public let onUpdateSimpleDns: (WorkspaceSimpleDnsConfig) -> Void
    public let onRefreshRules: @MainActor () async -> Void
    public let onQueryDns: (String, String, String?) -> Void
    public let onFlushFakeIp: () -> Void
    public let onClearDnsCache: () -> Void
    public let onClearAllCache: () -> Void

    @State private var ruleSearch: String = ""
    @State private var domainInput: String = ""
    @State private var recordType: String = "A"
    @State private var serverInput: String = ""
    @State private var showClearAllConfirm: Bool = false
    @State private var showRemoteDetourPicker: Bool = false
    @State private var draftDns: WorkspaceSimpleDnsConfig
    @State private var directDnsText: String
    @State private var remoteDnsText: String
    @FocusState private var isRuleSearchFocused: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    public init(
        subtab: Binding<RoutingSubtab> = .constant(.schemes),
        availableSubtabs: [RoutingSubtab] = RoutingSubtab.allCases,
        workspace: WorkspaceDocument = WorkspaceDocument(),
        rules: [RuleMetric],
        outboundMode: String = "rule",
        groups: [OutboundGroupSnapshot] = [],
        dnsResponse: DnsQueryResponse?,
        dnsError: String?,
        isQueryingDns: Bool,
        cacheActionMessage: String?,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        pendingRuleDraftDomain: String? = nil,
        onConsumePendingRuleDraftDomain: @escaping () -> Void = {},
        onConsumeSearchFocus: @escaping () -> Void = {},
        onSelectScheme: @escaping (String) -> Void = { _ in },
        onCreateScheme: @escaping (String) -> Void = { _ in },
        onDuplicateScheme: @escaping (String) -> Void = { _ in },
        onDeleteScheme: @escaping (String) -> Void = { _ in },
        onUpdateScheme: @escaping (WorkspaceRoutingScheme) -> Void = { _ in },
        onUpdateSimpleDns: @escaping (WorkspaceSimpleDnsConfig) -> Void = { _ in },
        onRefreshRules: @escaping @MainActor () async -> Void,
        onQueryDns: @escaping (String, String, String?) -> Void,
        onFlushFakeIp: @escaping () -> Void,
        onClearDnsCache: @escaping () -> Void,
        onClearAllCache: @escaping () -> Void
    ) {
        self._subtab = subtab
        self.availableSubtabs = availableSubtabs.isEmpty ? RoutingSubtab.allCases : availableSubtabs
        self.workspace = workspace
        self.rules = rules
        self.outboundMode = outboundMode
        self.groups = groups
        self.dnsResponse = dnsResponse
        self.dnsError = dnsError
        self.isQueryingDns = isQueryingDns
        self.cacheActionMessage = cacheActionMessage
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.pendingRuleDraftDomain = pendingRuleDraftDomain
        self.onConsumePendingRuleDraftDomain = onConsumePendingRuleDraftDomain
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onSelectScheme = onSelectScheme
        self.onCreateScheme = onCreateScheme
        self.onDuplicateScheme = onDuplicateScheme
        self.onDeleteScheme = onDeleteScheme
        self.onUpdateScheme = onUpdateScheme
        self.onUpdateSimpleDns = onUpdateSimpleDns
        self.onRefreshRules = onRefreshRules
        self.onQueryDns = onQueryDns
        self.onFlushFakeIp = onFlushFakeIp
        self.onClearDnsCache = onClearDnsCache
        self.onClearAllCache = onClearAllCache
        self._draftDns = State(initialValue: workspace.dns.simple)
        self._directDnsText = State(initialValue: workspace.dns.simple.directDns.joined(separator: ", "))
        self._remoteDnsText = State(initialValue: workspace.dns.simple.remoteDns.joined(separator: ", "))
    }

    private var filteredRules: [RuleMetric] {
        let q = ruleSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return rules }
        return rules.filter {
            let normTarget = NexusDisplayCopy.outboundTargetDisplayTitle($0.targetDisplayTitle, fallbackTag: $0.target).lowercased()
            return $0.type.lowercased().contains(q)
                || $0.action.lowercased().contains(q)
                || $0.target.lowercased().contains(q)
                || $0.targetDisplayTitle.lowercased().contains(q)
                || normTarget.contains(q)
                || $0.summary.lowercased().contains(q)
                || String($0.index).contains(q)
        }
    }

    private var effectiveSubtab: RoutingSubtab {
        if availableSubtabs.contains(subtab) { return subtab }
        return availableSubtabs.first ?? .schemes
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if availableSubtabs.count > 1 {
                routingSubtabBar
            }

            switch effectiveSubtab {
            case .schemes:
                RoutingSchemesPane(
                    workspace: workspace,
                    pendingRuleDraftDomain: pendingRuleDraftDomain,
                    onConsumePendingRuleDraftDomain: onConsumePendingRuleDraftDomain,
                    onSelectScheme: onSelectScheme,
                    onCreateScheme: onCreateScheme,
                    onDuplicateScheme: onDuplicateScheme,
                    onDeleteScheme: onDeleteScheme,
                    onUpdateScheme: onUpdateScheme
                )
            case .rules:
                rulesSection
            case .dns:
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        SimpleDnsConfigCard(
                            workspace: workspace,
                            draftDns: $draftDns,
                            directDnsText: $directDnsText,
                            remoteDnsText: $remoteDnsText,
                            onPickRemoteDetour: { showRemoteDetourPicker = true },
                            onSave: onUpdateSimpleDns
                        )
                        DnsInspectorCard(
                            domainInput: $domainInput,
                            recordType: $recordType,
                            serverInput: $serverInput,
                            isCompactLayout: isCompactLayout,
                            isQueryingDns: isQueryingDns,
                            dnsError: dnsError,
                            dnsResponse: dnsResponse,
                            onQuery: { triggerDnsQuery() }
                        )
                        cacheControlsBar
                    }
                    .padding(.bottom, 8)
                }
            }
        }
        .padding()
        .task { if rules.isEmpty { await onRefreshRules() } }
        .onAppear { consumePendingSearchFocusIfNeeded() }
        .onChange(of: focusSearchTrigger) { _, _ in consumePendingSearchFocusIfNeeded() }
        .onChange(of: workspace.dns.simple) { _, next in
            draftDns = next
            directDnsText = next.directDns.joined(separator: ", ")
            remoteDnsText = next.remoteDns.joined(separator: ", ")
        }
        .sheet(isPresented: $showRemoteDetourPicker) {
            VirtualizedTargetPickerSheet(
                title: "远端 DNS 前置",
                options: TargetPickerOption.allTargets(from: workspace),
                selectedIds: [draftDns.remoteDetourTarget],
                allowsMultiple: false,
                onConfirm: { ids in
                    if let first = ids.first { draftDns.remoteDetourTarget = first }
                    showRemoteDetourPicker = false
                },
                onCancel: { showRemoteDetourPicker = false }
            )
        }
        .confirmationDialog("清空缓存？", isPresented: $showClearAllConfirm, titleVisibility: .visible) {
            Button("清空缓存", role: .destructive, action: onClearAllCache)
            Button("取消", role: .cancel) {}
        }
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: subtab)
        #endif
    }

    private var routingSubtabBar: some View {
        let outerShape = RoundedRectangle(cornerRadius: NexusCornerRadius.modeBar, style: .continuous)
        let trackShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let pillShape = RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous)
        let increased = contrast == .increased

        return HStack(spacing: 3) {
            ForEach(availableSubtabs) { tab in
                let isSelected = effectiveSubtab == tab
                Button {
                    subtab = tab
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: subtabIcon(tab))
                            .font(.caption.weight(.semibold))
                            .accessibilityHidden(true)
                        Text(tab.rawValue)
                            .font(.subheadline.weight(isSelected ? .bold : .semibold))
                        if tab == .rules && !rules.isEmpty {
                            Text("\(rules.count)")
                                .font(.caption2.weight(.bold).monospacedDigit())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(
                                    isSelected ? theme.accentFillInk.opacity(0.18) : theme.insetSurface,
                                    in: Capsule()
                                )
                        }
                    }
                    .foregroundStyle(isSelected ? theme.accentFillInk : theme.secondaryInk)
                    .frame(maxWidth: .infinity)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #else
                    .frame(minHeight: 34)
                    #endif
                    .background(
                        isSelected ? theme.accentFill : Color.clear,
                        in: pillShape
                    )
                    .contentShape(pillShape)
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.control))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isSelected)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: trackShape)
        .padding(4)
        .background(theme.cardSurface, in: outerShape)
        .overlay(
            outerShape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    private func subtabIcon(_ tab: RoutingSubtab) -> String {
        switch tab {
        case .schemes: return "point.3.connected.trianglepath.dotted"
        case .rules: return "list.bullet.rectangle"
        case .dns: return "globe"
        }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch {
            subtab = .rules
            isRuleSearchFocused = true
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

    private var cacheControlsBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    cacheActionButtons
                    Spacer(minLength: 4)
                    if let msg = cacheActionMessage, !msg.isEmpty {
                        Text(msg).font(.caption.monospacedDigit()).foregroundStyle(theme.secondaryInk)
                    }
                }
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) { cacheActionButtons }
                    if let msg = cacheActionMessage, !msg.isEmpty {
                        Text(msg).font(.caption.monospacedDigit()).foregroundStyle(theme.secondaryInk)
                    }
                }
            }
        }
        .bentoCard(padding: 14, cornerRadius: NexusCornerRadius.modeBar)
    }

    @ViewBuilder
    private var cacheActionButtons: some View {
        cachePillButton("刷新 FakeIP", systemImage: "sparkles", tint: theme.accentText, action: onFlushFakeIp)
        cachePillButton("清 DNS", systemImage: "trash", tint: theme.secondaryInk, action: onClearDnsCache)
        cachePillButton("清空缓存", systemImage: "xmark.bin", tint: theme.danger) {
            showClearAllConfirm = true
        }
    }

    private func cachePillButton(_ title: String, systemImage: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    tint == theme.danger ? theme.danger.opacity(theme.pillFillOpacity) : theme.wellSurface,
                    in: Capsule()
                )
        }
        .buttonStyle(NexusPillButtonStyle())
    }

    private var rulesSection: some View {
        let filtered = filteredRules
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                NexusBentoSearchField("搜索生效规则…", text: $ruleSearch, accessibilityLabel: "搜索规则", focus: $isRuleSearchFocused)
                NexusCapsuleBadge("\(filtered.count)/\(rules.count)", tint: theme.secondaryInk, fill: theme.wellSurface)
                NexusCircleIconButton(systemImage: "arrow.clockwise", tint: theme.secondaryInk, fill: theme.wellSurface, tooltip: "刷新规则") {
                    Task { await onRefreshRules() }
                }
            }
            .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.modeBar)

            if rules.isEmpty {
                ContentUnavailableView {
                    Label("暂无规则", systemImage: "list.bullet.rectangle")
                } actions: {
                    Button("刷新") { Task { await onRefreshRules() } }
                        .buttonStyle(NexusProminentButtonStyle())
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
            } else if filtered.isEmpty {
                ContentUnavailableView {
                    Label("未找到“\(ruleSearch)”", systemImage: "magnifyingglass")
                } actions: {
                    Button("重置") { ruleSearch = "" }.buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
            } else {
                let activeIndex = matchedRuleIndex
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(filtered) { rule in
                            let queryable = DomainRouteExplainer.firstQueryableDomain(in: rule.summary)
                            RuleListRow(
                                rule: rule,
                                isMatched: activeIndex == rule.index,
                                queryableDomain: queryable,
                                onQueryDomain: { host in
                                    domainInput = host
                                    subtab = .dns
                                    triggerDnsQuery()
                                }
                            )
                            .contextMenu {
                                if let queryable {
                                    Button("查询域名") {
                                        domainInput = queryable
                                        subtab = .dns
                                        triggerDnsQuery()
                                    }
                                }
                                Button("复制条件") { NexusByteFormat.copyToClipboard(rule.summary) }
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

    private var matchedRuleIndex: Int? {
        guard DomainRouteExplainer.looksLikeDomainQuery(domainInput) else { return nil }
        return DomainRouteExplainer.explain(domain: domainInput, outboundMode: outboundMode, rules: rules, groups: groups).matchedRuleIndex
    }

    private func triggerDnsQuery() {
        let domain = domainInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !domain.isEmpty else { return }
        let server = serverInput.trimmingCharacters(in: .whitespacesAndNewlines)
        onQueryDns(domain, recordType, server.isEmpty ? nil : server)
    }
}
#endif
