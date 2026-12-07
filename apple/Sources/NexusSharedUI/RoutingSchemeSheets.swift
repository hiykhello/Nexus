#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Bento modal for creating a new named Routing Scheme.
internal struct NewRoutingSchemeSheet: View {
    @Binding var schemeName: String
    let onCreate: (String) -> Void
    let onCancel: () -> Void
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("方案名称")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                    TextField("例如：办公分流", text: $schemeName)
                        .textFieldStyle(.plain)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .background(
                            theme.wellSurface,
                            in: RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
                        )
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
            .navigationTitle("新建方案")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("创建") {
                        let name = schemeName.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !name.isEmpty { onCreate(name) }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(schemeName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 360, minHeight: 190)
        #endif
    }
}

/// FlClash Bento modal for adding a domain / IP routing rule into the active scheme.
internal struct AddSchemeRuleSheet: View {
    let workspace: WorkspaceDocument
    let onAdd: (WorkspaceRoutingRule) -> Void
    let onCancel: () -> Void

    @State private var domainInput: String
    @State private var ipInput: String = ""
    @State private var selectedTarget: String = WorkspaceDocument.canonicalProxyGroupId
    @State private var showTargetPicker: Bool = false
    @Environment(\.nexusTheme) private var theme

    init(
        workspace: WorkspaceDocument,
        initialDomain: String = "",
        onAdd: @escaping (WorkspaceRoutingRule) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.workspace = workspace
        self.onAdd = onAdd
        self.onCancel = onCancel
        self._domainInput = State(initialValue: initialDomain)
    }

    private var isValid: Bool {
        !domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !ipInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        let insetShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let targetTitle = NexusDisplayCopy.outboundTargetDisplayTitle(
            workspace.targetDisplayName(for: selectedTarget),
            fallbackTag: selectedTarget
        )

        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("域名（逗号分隔）")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        TextField("example.com, api.github.com", text: $domainInput)
                            .textFieldStyle(.plain)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .background(theme.wellSurface, in: insetShape)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("IP / CIDR")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        TextField("10.0.0.0/8", text: $ipInput)
                            .textFieldStyle(.plain)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .background(theme.wellSurface, in: insetShape)
                    }

                    HStack {
                        Text("出站目标")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(theme.secondaryInk)
                        Spacer()
                        Button {
                            showTargetPicker = true
                        } label: {
                            HStack(spacing: 5) {
                                Text(targetTitle)
                                    .font(.caption.weight(.bold))
                                Image(systemName: "chevron.up.chevron.down")
                                    .font(.caption2)
                            }
                            .foregroundStyle(theme.accentText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                    }
                    .padding(12)
                    .background(theme.wellSurface, in: insetShape)
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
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
        .frame(minWidth: 420, minHeight: 280)
        #endif
    }
}
#endif
