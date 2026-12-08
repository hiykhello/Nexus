#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// FlClash Bento-harmonized collapsed `Settings -> Advanced` section — the ONLY location
/// in the app that exposes `Raw Config` (`原始配置`) and low-level runtime diagnostics.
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
            DisclosureGroup(isExpanded: $isExpanded) {
                VStack(alignment: .leading, spacing: 12) {
                    rawConfigsSubsection
                    diagnosticsInsetGroup
                }
                .padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    Text("高级")
                        .font(.subheadline.weight(.semibold))
                    NexusCapsuleBadge("进阶", tint: theme.secondaryInk, fill: theme.wellSurface)
                }
            }
        }
        .sheet(isPresented: $showAddRawConfigSheet) {
            addRawConfigSheet
        }
    }

    private var rawConfigsSubsection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("原始配置")
                    .font(.subheadline.weight(.bold))
                NexusCapsuleBadge("\(model.workspace.rawConfigs.count)", tint: theme.secondaryInk, fill: theme.wellSurface)
                Spacer()
                if model.workspace.activeRawConfig != nil {
                    Button {
                        Task { await model.exitRawConfigMode() }
                    } label: {
                        Text("退出")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.warning)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6)
                            .background(theme.warning.opacity(theme.pillFillOpacity), in: Capsule())
                    }
                    .buttonStyle(NexusPillButtonStyle())
                }
                Button {
                    draftName = ""
                    draftContent = ""
                    draftOverrideDns = false
                    showAddRawConfigSheet = true
                } label: {
                    Label("新建", systemImage: "plus")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.accentText)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                }
                .buttonStyle(NexusPillButtonStyle())
            }

            if model.workspace.rawConfigs.isEmpty {
                Text("暂无原始配置")
                    .font(.caption)
                    .foregroundStyle(theme.secondaryInk)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        theme.wellSurface,
                        in: RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
                    )
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.workspace.rawConfigs) { cfg in
                        rawConfigRowCard(cfg)
                    }
                }
            }
        }
    }

    private func rawConfigRowCard(_ cfg: WorkspaceRawConfig) -> some View {
        let isActive = model.workspace.activeConfigMode == "raw_config:\(cfg.id)"
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let badgeTint: Color = isActive ? theme.warning : (cfg.untrusted ? theme.accentText : theme.secondaryInk)
        let badgeFill: Color = isActive
            ? theme.warning.opacity(theme.pillFillOpacity)
            : (cfg.untrusted ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.insetSurface)
        let badgeLabel = isActive ? "生效中" : (cfg.untrusted ? "外部" : "本地")

        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(cfg.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                    NexusCapsuleBadge(badgeLabel, tint: badgeTint, fill: badgeFill)
                }
            }
            Spacer(minLength: 4)
            Button {
                Task {
                    if isActive {
                        await model.exitRawConfigMode()
                    } else {
                        await model.activateRawConfig(cfg.id)
                    }
                }
            } label: {
                Text(isActive ? "退出" : "启用")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isActive ? theme.warning : theme.accentText)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(
                        isActive ? theme.warning.opacity(theme.pillFillOpacity) : theme.cardSurface,
                        in: Capsule()
                    )
            }
            .buttonStyle(NexusPillButtonStyle())

            NexusCircleIconButton(
                systemImage: "trash",
                tint: theme.danger,
                fill: theme.danger.opacity(theme.pillFillOpacity),
                tooltip: "删除原始配置",
                role: .destructive
            ) {
                Task { await model.deleteRawConfig(cfg.id) }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(theme.wellSurface, in: shape)
    }

    private var diagnosticsInsetGroup: some View {
        NexusBentoInsetGroup(padding: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text("并发策略")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                TextField("例如：auto 或 4", text: $model.hostConfig.workersSpec)
                    .textFieldStyle(.plain)
                    .font(.caption.monospaced())
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)

            HStack(spacing: 8) {
                Text("控制请求统计")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                Spacer(minLength: 4)
                NexusCapsuleBadge(
                    "授权 \(model.diagnostics.authorizedRequests)",
                    tint: theme.signalEmerald,
                    fill: theme.signalEmerald.opacity(theme.pillFillOpacity)
                )
                NexusCapsuleBadge(
                    "拒绝 \(model.diagnostics.unauthorizedRequests)",
                    tint: model.diagnostics.unauthorizedRequests > 0 ? theme.danger : theme.secondaryInk,
                    fill: model.diagnostics.unauthorizedRequests > 0 ? theme.danger.opacity(theme.pillFillOpacity) : theme.cardSurface
                )
            }

            if !model.endpoints.isEmpty {
                Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)
                VStack(alignment: .leading, spacing: 6) {
                    Text("运行端点")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                    ForEach(model.endpoints) { ep in
                        let lower = ep.state.lowercased()
                        let ok = lower == "up" || lower == "running" || lower == "online" || lower == "connected"
                        HStack(spacing: 6) {
                            Text(ep.displayTitle)
                                .font(.caption.weight(.semibold))
                                .lineLimit(1)
                            if !ep.kind.isEmpty {
                                Text(ep.kind.uppercased())
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(theme.secondaryInk)
                            }
                            Spacer(minLength: 4)
                            NexusCapsuleBadge(
                                NexusDisplayCopy.coreStateTitle(ep.state),
                                tint: ok ? theme.signalEmerald : theme.warning,
                                fill: (ok ? theme.signalEmerald : theme.warning).opacity(theme.pillFillOpacity)
                            )
                        }
                    }
                }
            }
        }
    }

    private var addRawConfigSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    NexusBentoInsetGroup(padding: 12) {
                        TextField("配置名称", text: $draftName)
                            .textFieldStyle(.plain)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        Toggle("覆盖 DNS 配置", isOn: $draftOverrideDns)
                            .font(.subheadline)
                    }

                    NexusBentoInsetGroup(padding: 12) {
                        Text("原始配置内容")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        TextEditor(text: $draftContent)
                            .font(.caption.monospaced())
                            .scrollContentBackground(.hidden)
                            .frame(minHeight: 200)
                    }
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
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
        .frame(minWidth: 500, minHeight: 400)
        #endif
    }
}
#endif
