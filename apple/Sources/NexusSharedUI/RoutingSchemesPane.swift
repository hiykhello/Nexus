#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Named Routing Schemes (`路由方案`) editor subtab under `Routing` (`Schemes | Rules | DNS`).
/// Allows switching, creating, duplicating, deleting, setting `Default Target` via virtualized picker,
/// editing `domain_strategy`, and inspecting/toggling scheme rules.
public struct RoutingSchemesPane: View {
    public let workspace: WorkspaceDocument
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
    @Environment(\.nexusTheme) private var theme

    private let domainStrategies = ["as-is", "ip-if-non-match", "ip-on-demand"]

    public init(
        workspace: WorkspaceDocument,
        onSelectScheme: @escaping (String) -> Void,
        onCreateScheme: @escaping (String) -> Void,
        onDuplicateScheme: @escaping (String) -> Void,
        onDeleteScheme: @escaping (String) -> Void,
        onUpdateScheme: @escaping (WorkspaceRoutingScheme) -> Void
    ) {
        self.workspace = workspace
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
            newSchemeSheet
        }
        .sheet(isPresented: $showDefaultTargetPicker) {
            let options = TargetPickerOption.allTargets(from: workspace)
            VirtualizedTargetPickerSheet(
                title: "默认出站",
                options: options,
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
                onAdd: { rule in
                    var updated = activeScheme
                    updated.rules.append(rule)
                    onUpdateScheme(updated)
                    showAddRuleSheet = false
                },
                onCancel: { showAddRuleSheet = false }
            )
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
                if let target = pendingDeleteScheme {
                    onDeleteScheme(target.id)
                }
                pendingDeleteScheme = nil
            }
            Button("取消", role: .cancel) { pendingDeleteScheme = nil }
        }
    }

    private var schemeRailBar: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(workspace.routingSchemes) { scheme in
                        let selected = scheme.id == activeScheme.id
                        Button {
                            onSelectScheme(scheme.id)
                        } label: {
                            HStack(spacing: 5) {
                                Text(scheme.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("\(scheme.rules.count)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(
                                selected ? theme.accentFill.opacity(0.16) : theme.wellSurface,
                                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(selected ? theme.accentFill : theme.hairlineBorder, lineWidth: selected ? 1.25 : 1)
                            )
                        }
                        .buttonStyle(NexusPillButtonStyle())
                    }
                }
            }
            Button {
                newSchemeName = ""
                showNewSchemeSheet = true
            } label: {
                Label("新建", systemImage: "plus")
            }
            .buttonStyle(NexusProminentButtonStyle())
        }
    }

    private var activeSchemeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(activeScheme.name)
                    .font(.headline)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Button("复制") {
                    onDuplicateScheme(activeScheme.id)
                }
                .buttonStyle(.bordered)
                if workspace.routingSchemes.count > 1 {
                    Button("删除", role: .destructive) {
                        pendingDeleteScheme = activeScheme
                    }
                    .buttonStyle(.bordered)
                }
            }

            HStack(spacing: 10) {
                Text("默认出站")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    showDefaultTargetPicker = true
                } label: {
                    HStack(spacing: 4) {
                        Text(workspace.targetDisplayName(for: activeScheme.defaultTarget))
                            .font(.subheadline.weight(.medium))
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .buttonStyle(.bordered)
            }

            HStack(spacing: 10) {
                Text("域名策略")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                Picker("域名策略", selection: Binding(
                    get: { activeScheme.domainStrategy },
                    set: { next in
                        var updated = activeScheme
                        updated.domainStrategy = next
                        onUpdateScheme(updated)
                    }
                )) {
                    ForEach(domainStrategies, id: \.self) { strat in
                        Text(NexusDisplayCopy.domainStrategyTitle(strat)).tag(strat)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 320)
            }
        }
        .bentoCard(padding: 12)
    }

    private var schemeRulesCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("方案规则 (\(activeScheme.rules.count))")
                    .font(.headline)
                Spacer()
                Button {
                    showAddRuleSheet = true
                } label: {
                    Label("添加规则", systemImage: "plus")
                }
                .buttonStyle(.bordered)
            }

            if activeScheme.rules.isEmpty {
                ContentUnavailableView("暂无规则", systemImage: "list.bullet.rectangle")
            } else {
                List {
                    ForEach(activeScheme.rules) { rule in
                        schemeRuleRow(rule)
                    }
                }
                .scrollContentBackground(.hidden)
            }
        }
    }

    private func schemeRuleRow(_ rule: WorkspaceRoutingRule) -> some View {
        let condition = ruleConditionSummary(rule)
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
            .disabled(rule.locked)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(condition)
                        .font(.caption.monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if rule.locked {
                        Image(systemName: "lock.fill")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if rule.targetMissing {
                        Text("目标缺失")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(theme.danger)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(theme.danger.opacity(0.14), in: Capsule())
                    }
                }
            }
            Spacer(minLength: 4)
            Text(workspace.targetDisplayName(for: rule.target))
                .font(.caption.weight(.semibold))
                .foregroundStyle(targetTint(rule.target))
                .lineLimit(1)
            if !rule.locked {
                Button(role: .destructive) {
                    var updated = activeScheme
                    updated.rules.removeAll { $0.id == rule.id }
                    onUpdateScheme(updated)
                } label: {
                    Image(systemName: "trash")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
            }
        }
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

    private var newSchemeSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                TextField("方案名称", text: $newSchemeName)
                    .textFieldStyle(.roundedBorder)
                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("新建路由方案")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showNewSchemeSheet = false }
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("创建") {
                        let name = newSchemeName.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !name.isEmpty {
                            onCreateScheme(name)
                            showNewSchemeSheet = false
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(newSchemeName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 340, minHeight: 150)
        #endif
    }
}

private struct AddSchemeRuleSheet: View {
    let workspace: WorkspaceDocument
    let onAdd: (WorkspaceRoutingRule) -> Void
    let onCancel: () -> Void

    @State private var domainInput: String = ""
    @State private var ipInput: String = ""
    @State private var selectedTarget: String = WorkspaceDocument.canonicalProxyGroupId
    @State private var showTargetPicker: Bool = false

    private var isValid: Bool {
        !domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !ipInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField("域名（逗号分隔）", text: $domainInput)
                TextField("IP / CIDR（逗号分隔）", text: $ipInput)
                HStack {
                    Text("出站目标")
                    Spacer()
                    Button(workspace.targetDisplayName(for: selectedTarget)) {
                        showTargetPicker = true
                    }
                    .buttonStyle(.bordered)
                }
            }
            .formStyle(.grouped)
            .navigationTitle("添加规则")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("添加") {
                        let domains = domainInput.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                        let ips = ipInput.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                        let rule = WorkspaceRoutingRule(
                            id: WorkspaceTagGenerator.makeFreshV2ID(prefix: "rule_"),
                            enabled: true,
                            target: selectedTarget,
                            domains: domains,
                            ips: ips
                        )
                        onAdd(rule)
                    }
                    .disabled(!isValid)
                }
            }
            .sheet(isPresented: $showTargetPicker) {
                VirtualizedTargetPickerSheet(
                    title: "选择目标",
                    options: TargetPickerOption.allTargets(from: workspace),
                    selectedIds: [selectedTarget],
                    allowsMultiple: false,
                    onConfirm: { ids in
                        if let first = ids.first { selectedTarget = first }
                        showTargetPicker = false
                    },
                    onCancel: { showTargetPicker = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 400, minHeight: 240)
        #endif
    }
}
#endif
