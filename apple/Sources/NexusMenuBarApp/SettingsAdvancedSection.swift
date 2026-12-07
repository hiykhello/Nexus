#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Collapsed `Settings -> Advanced` section — the ONLY location in the app that exposes
/// `Raw Config` (`原始配置`) and low-level runtime diagnostics (`DESIGN.md` KDL-Unawareness contract).
struct SettingsAdvancedSection: View {
    @Bindable var model: NexusAppModel
    @State private var isExpanded: Bool = false
    @State private var showAddRawConfigSheet: Bool = false
    @State private var draftName: String = ""
    @State private var draftContent: String = ""
    @State private var draftOverrideDns: Bool = false
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section {
            DisclosureGroup("高级", isExpanded: $isExpanded) {
                rawConfigsSubsection
                Divider()
                TextField("并发策略 (auto / max)", text: $model.hostConfig.workersSpec)
                    .font(.body.monospaced())
                LabeledContent(
                    "请求统计",
                    value: "\(model.diagnostics.authorizedRequests) / \(model.diagnostics.unauthorizedRequests)"
                )
                .font(.caption.monospacedDigit())
            }
        }
        .sheet(isPresented: $showAddRawConfigSheet) {
            addRawConfigSheet
        }
    }

    @ViewBuilder
    private var rawConfigsSubsection: some View {
        HStack {
            Text("原始配置 (\(model.workspace.rawConfigs.count))")
                .font(.subheadline.weight(.semibold))
            Spacer()
            if model.workspace.activeRawConfig != nil {
                Button("退出原始配置") {
                    Task { await model.exitRawConfigMode() }
                }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #else
                .controlSize(.small)
                #endif
            }
            Button {
                draftName = ""
                draftContent = ""
                draftOverrideDns = false
                showAddRawConfigSheet = true
            } label: {
                Label("新建", systemImage: "plus")
            }
            .buttonStyle(.bordered)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .controlSize(.small)
            #endif
        }

        if model.workspace.rawConfigs.isEmpty {
            Text("暂无原始配置")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(model.workspace.rawConfigs) { cfg in
                let isActive = model.workspace.activeConfigMode == "raw_config:\(cfg.id)"
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(cfg.displayName)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                        Text(isActive ? "当前生效" : (cfg.untrusted ? "外部来源" : "本地配置"))
                            .font(.caption2)
                            .foregroundStyle(isActive ? theme.warning : .secondary)
                    }
                    Spacer()
                    if isActive {
                        Button("退出") {
                            Task { await model.exitRawConfigMode() }
                        }
                        .buttonStyle(.bordered)
                        #if os(iOS)
                        .frame(minHeight: 44)
                        #else
                        .controlSize(.small)
                        #endif
                    } else {
                        Button("启用") {
                            Task { await model.activateRawConfig(cfg.id) }
                        }
                        .buttonStyle(.bordered)
                        #if os(iOS)
                        .frame(minHeight: 44)
                        #else
                        .controlSize(.small)
                        #endif
                    }
                    Button(role: .destructive) {
                        Task { await model.deleteRawConfig(cfg.id) }
                    } label: {
                        Image(systemName: "trash")
                            #if os(iOS)
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(Rectangle())
                            #endif
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("删除原始配置")
                }
            }
        }
    }

    private var addRawConfigSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 10) {
                TextField("名称", text: $draftName)
                    .textFieldStyle(.roundedBorder)
                Toggle("覆盖 DNS 配置", isOn: $draftOverrideDns)
                TextEditor(text: $draftContent)
                    .font(.caption.monospaced())
                    .frame(minHeight: 220)
            }
            .padding()
            .navigationTitle("新建原始配置")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showAddRawConfigSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                        let bodyText = draftContent
                        let overrideDns = draftOverrideDns
                        Task {
                            await model.addRawConfig(
                                name: name.isEmpty ? "原始配置" : name,
                                kdl: bodyText,
                                overrideDns: overrideDns
                            )
                            showAddRawConfigSheet = false
                        }
                    }
                    .disabled(draftContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 340)
        #endif
    }
}
#endif
