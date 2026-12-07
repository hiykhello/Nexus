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

/// Cross-platform `Routing` (`路由`) screen hosting `Schemes | Rules | DNS`.
/// Renders `targetDisplayTitle` everywhere and exposes Core-1:1 SimpleDNS settings (zero 3 dead toggles).
public struct RulesDnsView: View {
    @Binding public var subtab: RoutingSubtab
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
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .body) private var recordPickerWidth: CGFloat = 92
    @ScaledMetric(relativeTo: .body) private var serverFieldWidth: CGFloat = 170
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private let recordTypes = ["A", "AAAA", "CNAME", "HTTPS", "SVCB", "TXT", "MX", "NS", "SRV"]
    private let dnsStrategies = ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"]

    public init(
        subtab: Binding<RoutingSubtab> = .constant(.schemes),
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
            $0.type.lowercased().contains(q)
                || $0.action.lowercased().contains(q)
                || $0.target.lowercased().contains(q)
                || $0.targetDisplayTitle.lowercased().contains(q)
                || $0.summary.lowercased().contains(q)
                || String($0.index).contains(q)
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Picker("路由视图", selection: $subtab) {
                ForEach(RoutingSubtab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            switch subtab {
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
                    VStack(alignment: .leading, spacing: 12) {
                        simpleDnsConfigCard
                        dnsInspectorCard
                        cacheControlsBar
                    }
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

    private var fakeIpv6Valid: Bool {
        draftDns.fakeIpV6Pool.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(draftDns.fakeIpV6Pool)
    }

    private var simpleDnsConfigCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("DNS")
                    .font(.headline)
                Spacer()
                Button("保存") {
                    var updated = draftDns
                    updated.directDns = directDnsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    updated.remoteDns = remoteDnsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    onUpdateSimpleDns(updated)
                }
                .buttonStyle(NexusProminentButtonStyle())
                .disabled(!fakeIpv6Valid)
            }

            HStack(spacing: 8) {
                Text("直连 DNS").font(.caption).foregroundStyle(.secondary).frame(width: 72, alignment: .leading)
                TextField("local, 223.5.5.5", text: $directDnsText).textFieldStyle(.roundedBorder)
            }
            HStack(spacing: 8) {
                Text("远端 DNS").font(.caption).foregroundStyle(.secondary).frame(width: 72, alignment: .leading)
                TextField("https://1.1.1.1/dns-query", text: $remoteDnsText).textFieldStyle(.roundedBorder)
            }
            HStack(spacing: 8) {
                Text("远端前置").font(.caption).foregroundStyle(.secondary).frame(width: 72, alignment: .leading)
                Button(NexusDisplayCopy.outboundTargetDisplayTitle(workspace.targetDisplayName(for: draftDns.remoteDetourTarget), fallbackTag: draftDns.remoteDetourTarget)) {
                    showRemoteDetourPicker = true
                }
                .buttonStyle(.bordered)
                Spacer()
                Picker("解析策略", selection: $draftDns.strategy) {
                    ForEach(dnsStrategies, id: \.self) { s in Text(NexusDisplayCopy.dnsStrategyTitle(s)).tag(s) }
                }
                .labelsHidden()
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 14) {
                    dnsOptionToggles
                }
                LazyVGrid(
                    columns: [
                        GridItem(.flexible(), alignment: .leading),
                        GridItem(.flexible(), alignment: .leading),
                    ],
                    alignment: .leading,
                    spacing: 8
                ) {
                    dnsOptionToggles
                }
            }
            .font(.caption)
            if draftDns.fakeIpEnabled {
                HStack(spacing: 8) {
                    TextField("IPv4 池", text: $draftDns.fakeIpV4Pool).textFieldStyle(.roundedBorder)
                    TextField("IPv6 池", text: $draftDns.fakeIpV6Pool).textFieldStyle(.roundedBorder)
                }
                if !fakeIpv6Valid {
                    Text("IPv6 池无效")
                        .font(.caption2)
                        .foregroundStyle(theme.danger)
                }
            }
        }
        .bentoCard(padding: 12)
    }

    @ViewBuilder
    private var dnsOptionToggles: some View {
        Toggle("FakeIP", isOn: $draftDns.fakeIpEnabled)
        Toggle("屏蔽 AAAA", isOn: $draftDns.blockAaaa)
        Toggle("屏蔽 HTTPS", isOn: $draftDns.blockSvcbHttps)
        Toggle("系统 Hosts", isOn: $draftDns.useSystemHosts)
    }

    private var dnsInspectorCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("DNS 查询", systemImage: "magnifyingglass.circle")
                    .font(.headline)
                Spacer()
                DeferredSpinnerView(isActive: isQueryingDns)
            }
            if isCompactLayout {
                VStack(alignment: .leading, spacing: 8) {
                    domainField
                    HStack(spacing: 8) {
                        recordTypePicker
                        serverField
                        queryButton
                    }
                }
            } else {
                HStack(spacing: 8) {
                    domainField.frame(minWidth: 140)
                    recordTypePicker.frame(minWidth: recordPickerWidth, maxWidth: recordPickerWidth + 24)
                    serverField.frame(minWidth: 120, idealWidth: serverFieldWidth, maxWidth: 220)
                    queryButton
                }
            }
            if let err = dnsError, !err.isEmpty {
                Text("查询失败：\(err)").font(.caption).foregroundStyle(theme.danger)
            }
            if let resp = dnsResponse {
                Divider()
                DnsResponseSummarySection(response: resp)
            }
        }
        .bentoCard(padding: 12)
    }

    private var domainField: some View {
        TextField("域名", text: $domainInput)
            .textFieldStyle(.roundedBorder)
            .onSubmit { triggerDnsQuery() }
            .accessibilityLabel("域名")
    }

    private var recordTypePicker: some View {
        Picker("类型", selection: $recordType) {
            ForEach(recordTypes, id: \.self) { t in Text(t).tag(t) }
        }
        .labelsHidden()
    }

    private var serverField: some View {
        TextField("服务器", text: $serverInput)
            .textFieldStyle(.roundedBorder)
            .onSubmit { triggerDnsQuery() }
    }

    private var queryButton: some View {
        Button("查询", action: triggerDnsQuery)
            .buttonStyle(NexusProminentButtonStyle())
            .disabled(isQueryingDns || domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }

    private var cacheControlsBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    cacheActionButtons
                    Spacer(minLength: 4)
                    if let msg = cacheActionMessage, !msg.isEmpty {
                        Text(msg).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) { cacheActionButtons }
                    if let msg = cacheActionMessage, !msg.isEmpty {
                        Text(msg).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var cacheActionButtons: some View {
        Button(action: onFlushFakeIp) { Label("刷新 FakeIP", systemImage: "sparkles") }
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
        Button(action: onClearDnsCache) { Label("清 DNS", systemImage: "trash") }
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
        Button { showClearAllConfirm = true } label: { Label("清空缓存", systemImage: "xmark.bin") }
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #endif
    }

    private var rulesSection: some View {
        let filtered = filteredRules
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("规则 (\(filtered.count)/\(rules.count))")
                    .font(.headline)
                Spacer(minLength: 8)
                TextField("搜索…", text: $ruleSearch)
                    .textFieldStyle(.roundedBorder)
                    .focused($isRuleSearchFocused)
                    .frame(maxWidth: 260)
                Button {
                    Task { await onRefreshRules() }
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
            }

            if rules.isEmpty {
                ContentUnavailableView {
                    Label("暂无规则", systemImage: "list.bullet.rectangle")
                } actions: {
                    Button("刷新") {
                        Task { await onRefreshRules() }
                    }
                    .buttonStyle(NexusProminentButtonStyle())
                }
            } else if filtered.isEmpty {
                ContentUnavailableView {
                    Label("未找到“\(ruleSearch)”", systemImage: "magnifyingglass")
                } actions: {
                    Button("重置") { ruleSearch = "" }.buttonStyle(.bordered)
                }
            } else {
                let activeIndex = matchedRuleIndex
                List(filtered) { rule in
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
                .scrollContentBackground(.hidden)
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
