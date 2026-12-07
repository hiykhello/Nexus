#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Material You Bento Routing Schemes (`路由方案`) editor subtab under `Routing`:
/// - `22pt` scheme switcher bar with capsule pills + prominent create button
/// - `26pt` active scheme Bento card with `18pt` `wellSurface` inset settings & concentric strategy selector
/// - `26pt` scheme rules Bento card hosting `16pt` tonal rule cards with capsule target badges
public struct RoutingSchemesPane: View {
    public let workspace: WorkspaceDocument
    public let pendingRuleDraftDomain: String?
    public let onConsumePendingRuleDraftDomain: () -> Void
    public let onSelectScheme: (String) -> Void
    public let onCreateScheme: (String) -> Void
    public let onDuplicateScheme: (String) -> Void
    public let onDeleteScheme: (String) -> Void
    public let onUpdateScheme: (WorkspaceRoutingScheme) -> Void

    @State private var showNewSchemeSheet: Bool = false
    @State private var newSchemeName: String = ""
    @State private var showDefaultTargetPicker: Bool = false
    @State private var pendingDeleteScheme: WorkspaceRoutingScheme?
    @State private var showAddRuleSheet: Bool = false
    @State private var initialRuleDomain: String = ""
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private let domainStrategies = ["as-is", "ip-if-non-match", "ip-on-demand"]

    public init(
        workspace: WorkspaceDocument,
        pendingRuleDraftDomain: String? = nil,
        onConsumePendingRuleDraftDomain: @escaping () -> Void = {},
        onSelectScheme: @escaping (String) -> Void,
        onCreateScheme: @escaping (String) -> Void,
        onDuplicateScheme: @escaping (String) -> Void,
        onDeleteScheme: @escaping (String) -> Void,
        onUpdateScheme: @escaping (WorkspaceRoutingScheme) -> Void
    ) {
        self.workspace = workspace
        self.pendingRuleDraftDomain = pendingRuleDraftDomain
        self.onConsumePendingRuleDraftDomain = onConsumePendingRuleDraftDomain
        self.onSelectScheme = onSelectScheme
        self.onCreateScheme = onCreateScheme
        self.onDuplicateScheme = onDuplicateScheme
        self.onDeleteScheme = onDeleteScheme
        self.onUpdateScheme = onUpdateScheme
    }

    private var activeScheme: WorkspaceRoutingScheme {
        workspace.activeRoutingScheme()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            schemeRailBar
            activeSchemeCard
            schemeRulesCard
        }
        .sheet(isPresented: $showNewSchemeSheet) {
            NewRoutingSchemeSheet(
                schemeName: $newSchemeName,
                onCreate: { name in
                    onCreateScheme(name)
                    showNewSchemeSheet = false
                },
                onCancel: { showNewSchemeSheet = false }
            )
        }
        .sheet(isPresented: $showDefaultTargetPicker) {
            VirtualizedTargetPickerSheet(
                title: "默认出站",
                options: TargetPickerOption.allTargets(from: workspace),
                selectedIds: [activeScheme.defaultTarget],
                allowsMultiple: false,
                onConfirm: { selected in
                    if let nextTarget = selected.first {
                        var updated = activeScheme
                        updated.defaultTarget = nextTarget
                        onUpdateScheme(updated)
                    }
                    showDefaultTargetPicker = false
                },
                onCancel: { showDefaultTargetPicker = false }
            )
        }
        .sheet(isPresented: $showAddRuleSheet) {
            AddSchemeRuleSheet(
                workspace: workspace,
                initialDomain: initialRuleDomain,
                onAdd: { rule in
                    var updated = activeScheme
                    updated.rules.append(rule)
                    onUpdateScheme(updated)
                    initialRuleDomain = ""
                    showAddRuleSheet = false
                },
                onCancel: {
                    initialRuleDomain = ""
                    showAddRuleSheet = false
                }
            )
        }
        .onAppear { consumePendingRuleDraftIfNeeded() }
        .onChange(of: pendingRuleDraftDomain) { _, _ in consumePendingRuleDraftIfNeeded() }
        .onChange(of: showAddRuleSheet) { _, isPresented in
            if !isPresented { initialRuleDomain = "" }
        }
        .confirmationDialog(
            "删除方案“\(pendingDeleteScheme?.name ?? "")”？",
            isPresented: Binding(
                get: { pendingDeleteScheme != nil },
                set: { if !$0 { pendingDeleteScheme = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                if let target = pendingDeleteScheme { onDeleteScheme(target.id) }
                pendingDeleteScheme = nil
            }
            Button("取消", role: .cancel) { pendingDeleteScheme = nil }
        }
    }

    private func consumePendingRuleDraftIfNeeded() {
        guard let domain = pendingRuleDraftDomain, !domain.isEmpty else { return }
        initialRuleDomain = domain
        showAddRuleSheet = true
        onConsumePendingRuleDraftDomain()
    }

    private var schemeRailBar: some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal) {
                HStack(spacing: 8) {
                    ForEach(workspace.routingSchemes) { scheme in
                        let selected = scheme.id == activeScheme.id
                        Button {
                            onSelectScheme(scheme.id)
                        } label: {
                            HStack(spacing: 6) {
                                Text(scheme.name)
                                    .font(.subheadline.weight(selected ? .bold : .semibold))
                                    .lineLimit(1)
                                Text("\(scheme.rules.count)")
                                    .font(.caption2.weight(.bold).monospacedDigit())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background(
                                        selected ? theme.accentFillInk.opacity(0.20) : theme.insetSurface,
                                        in: Capsule()
                                    )
                            }
                            .foregroundStyle(selected ? theme.accentFillInk : theme.secondaryInk)
                            .padding(.horizontal, 13)
                            .padding(.vertical, 7)
                            .background(selected ? theme.accentFill : theme.wellSurface, in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
            }
            .scrollIndicators(.hidden)

            Button {
                newSchemeName = ""
                showNewSchemeSheet = true
            } label: {
                Label("新建", systemImage: "plus")
            }
            .buttonStyle(NexusProminentButtonStyle())
        }
        .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.modeBar)
    }

    private var activeSchemeCard: some View {
        let increased = contrast == .increased
        let defaultTargetLabel = NexusDisplayCopy.outboundTargetDisplayTitle(
            workspace.targetDisplayName(for: activeScheme.defaultTarget),
            fallbackTag: activeScheme.defaultTarget
        )
        let defaultTint = targetTint(activeScheme.defaultTarget)

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Text(activeScheme.name)
                    .font(.headline.weight(.bold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                NexusCapsuleBadge("\(activeScheme.rules.count) 条规则", tint: theme.secondaryInk, fill: theme.wellSurface)
                Spacer(minLength: 4)
                Button {
                    onDuplicateScheme(activeScheme.id)
                } label: {
                    Label("复制", systemImage: "doc.on.doc")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(theme.wellSurface, in: Capsule())
                }
                .buttonStyle(NexusPillButtonStyle())
                if workspace.routingSchemes.count > 1 {
                    Button(role: .destructive) {
                        pendingDeleteScheme = activeScheme
                    } label: {
                        Label("删除", systemImage: "trash")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.danger)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6)
                            .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
                    }
                    .buttonStyle(NexusPillButtonStyle())
                }
            }

            NexusBentoInsetGroup {
                HStack(spacing: 10) {
                    Text("默认出站")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(theme.secondaryInk)
                    Spacer(minLength: 8)
                    Button {
                        showDefaultTargetPicker = true
                    } label: {
                        HStack(spacing: 5) {
                            Text(defaultTargetLabel)
                                .font(.caption.weight(.bold))
                                .foregroundStyle(defaultTint)
                            Image(systemName: "chevron.up.chevron.down")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                        }
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(theme.cardSurface, in: Capsule())
                        .overlay(
                            Capsule().strokeBorder(
                                increased ? theme.strongBorder : theme.hairlineBorder,
                                lineWidth: increased ? 1.5 : 0.75
                            )
                        )
                    }
                    .buttonStyle(NexusPillButtonStyle())
                }

                Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 10) {
                        Text("域名策略")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(theme.secondaryInk)
                        Spacer(minLength: 8)
                        domainStrategySelector
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        Text("域名策略")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(theme.secondaryInk)
                        domainStrategySelector
                    }
                }
            }
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }

    private var domainStrategySelector: some View {
        let increased = contrast == .increased
        return HStack(spacing: 3) {
            ForEach(domainStrategies, id: \.self) { strat in
                let isSelected = activeScheme.domainStrategy == strat
                Button {
                    var updated = activeScheme
                    updated.domainStrategy = strat
                    onUpdateScheme(updated)
                } label: {
                    Text(NexusDisplayCopy.domainStrategyTitle(strat))
                        .font(.caption.weight(isSelected ? .bold : .semibold))
                        .foregroundStyle(isSelected ? Color.primary : theme.secondaryInk)
                        .lineLimit(1)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(isSelected ? theme.cardSurface : Color.clear, in: Capsule())
                        .overlay(
                            Capsule().strokeBorder(
                                isSelected ? (increased ? theme.strongBorder : theme.hairlineBorder) : Color.clear,
                                lineWidth: increased ? 1.5 : 0.75
                            )
                        )
                }
                .buttonStyle(NexusPillButtonStyle())
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(theme.insetSurface, in: Capsule())
    }

    private var schemeRulesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("方案规则")
                    .font(.headline.weight(.bold))
                NexusCapsuleBadge("\(activeScheme.rules.count)", tint: theme.secondaryInk, fill: theme.wellSurface)
                Spacer()
                Button {
                    initialRuleDomain = ""
                    showAddRuleSheet = true
                } label: {
                    Label("添加规则", systemImage: "plus")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.accentText)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                }
                .buttonStyle(NexusPillButtonStyle())
            }

            if activeScheme.rules.isEmpty {
                ContentUnavailableView("暂无规则", systemImage: "list.bullet.rectangle")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(activeScheme.rules) { rule in
                            schemeRuleRow(rule)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }

    private func schemeRuleRow(_ rule: WorkspaceRoutingRule) -> some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let condition = ruleConditionSummary(rule)
        let targetTitle = NexusDisplayCopy.outboundTargetDisplayTitle(
            workspace.targetDisplayName(for: rule.target),
            fallbackTag: rule.target
        )
        let tint = targetTint(rule.target)

        return HStack(spacing: 10) {
            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { next in
                    var updated = activeScheme
                    if let idx = updated.rules.firstIndex(where: { $0.id == rule.id }) {
                        updated.rules[idx].enabled = next
                        onUpdateScheme(updated)
                    }
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.small)
            .accessibilityLabel("启用规则")
            .disabled(rule.locked)

            HStack(spacing: 6) {
                Text(condition)
                    .font(.caption.monospaced())
                    .foregroundStyle(rule.enabled ? Color.primary : theme.secondaryInk)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if rule.locked {
                    Image(systemName: "lock.fill")
                        .font(.caption2)
                        .foregroundStyle(theme.secondaryInk)
                }
                if rule.targetMissing {
                    NexusCapsuleBadge("目标缺失", tint: theme.danger, fill: theme.danger.opacity(theme.pillFillOpacity))
                }
            }

            Spacer(minLength: 4)

            NexusCapsuleBadge(targetTitle, tint: tint, fill: tint.opacity(theme.pillFillOpacity))

            if !rule.locked {
                NexusCircleIconButton(
                    systemImage: "trash",
                    tint: theme.danger,
                    fill: theme.danger.opacity(theme.pillFillOpacity),
                    tooltip: "删除规则",
                    role: .destructive
                ) {
                    var updated = activeScheme
                    updated.rules.removeAll { $0.id == rule.id }
                    onUpdateScheme(updated)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(theme.wellSurface, in: shape)
        .opacity(rule.enabled ? 1.0 : 0.68)
    }

    private func ruleConditionSummary(_ rule: WorkspaceRoutingRule) -> String {
        var parts: [String] = []
        if !rule.domains.isEmpty { parts.append(rule.domains.prefix(2).joined(separator: ", ")) }
        if !rule.ips.isEmpty { parts.append(rule.ips.prefix(2).joined(separator: ", ")) }
        if !rule.ruleSets.isEmpty { parts.append(rule.ruleSets.prefix(2).joined(separator: ", ")) }
        if !rule.ports.isEmpty { parts.append(":\(rule.ports.prefix(2).joined(separator: ","))") }
        if !rule.desktopProcess.isEmpty { parts.append(rule.desktopProcess.prefix(2).joined(separator: ", ")) }
        return parts.isEmpty ? "规则" : parts.joined(separator: " · ")
    }

    private func targetTint(_ target: String) -> Color {
        switch target.lowercased() {
        case "direct": return theme.signalEmerald
        case "block", "reject": return theme.danger
        default: return theme.accentText
        }
    }
}
#endif
