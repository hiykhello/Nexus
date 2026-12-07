#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Cross-platform Settings screen using native `.formStyle(.grouped)`, standardized platform
/// Storage controls (`SettingsStorageSection`), and collapsed Advanced + Raw Config (`SettingsAdvancedSection`).
struct SettingsView: View {
    @Bindable var model: NexusAppModel
    @State private var bearerTokenDraft: String = ""
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Form {
            appearanceThemeSection
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif
            #if os(macOS)
            localProxyAndLoginSection
            #endif
            tunAndElevationSection
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif
            controlApiAndKeychainSection
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif
            #if os(macOS)
            keyboardShortcutsSection
            #endif
            SettingsStorageSection(model: model)
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif
            SettingsAdvancedSection(model: model)
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
        .background(theme.canvasBackground)
        .safeAreaInset(edge: .bottom) {
            saveFooterBar
        }
        .task { await model.loadWorkspaceState() }
    }

    private var appearanceThemeSection: some View {
        Section("外观") {
            Picker("主题", selection: Binding(
                get: { model.themePreset },
                set: { model.setThemePreset($0) }
            )) {
                ForEach(NexusThemePreset.allCases) { preset in
                    Text(preset.displayTitle).tag(preset)
                }
            }
            .pickerStyle(.segmented)
            #if os(iOS)
            .sensoryFeedback(.selection, trigger: model.themePreset)
            #endif
        }
    }

    #if os(macOS)
    private var keyboardShortcutsSection: some View {
        Section("快捷键") {
            LabeledContent("快捷命令", value: "⌘K")
                .font(.caption.monospaced())
            LabeledContent("页内查找", value: "⌘F")
                .font(.caption.monospaced())
            LabeledContent("重载配置", value: "⌘R")
                .font(.caption.monospaced())
            LabeledContent("切换视图", value: "⌘1 – ⌘5")
                .font(.caption.monospaced())
        }
    }
    #endif

    private var saveFooterBar: some View {
        VStack(spacing: 0) {
            Rectangle()
                .fill(theme.hairlineBorder)
                .frame(height: 0.75)
            HStack(spacing: 10) {
                if let err = model.storageErrorMessage ?? model.actionErrorMessage, !err.isEmpty {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(theme.warning)
                        .lineLimit(1)
                } else {
                    Text(model.statusSummary)
                        .font(.caption)
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                Button("测试") {
                    Task { await model.refreshStatus() }
                }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
                Button("保存") {
                    Task { await model.saveHostConfig() }
                }
                .buttonStyle(NexusProminentButtonStyle())
                .disabled(model.isStorageBlocked)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .background(theme.cardSurface)
    }

    #if os(macOS)
    private var localProxyAndLoginSection: some View {
        Section("代理") {
            Toggle("混合代理", isOn: $model.hostConfig.desktop.enableMixed)
            TextField("监听地址", text: $model.hostConfig.desktop.mixedListen)
                .font(.body.monospaced())
            LabeledContent("开机自启", value: model.loginItemStatus.summaryText)
            HStack {
                Button("启用自启") { model.registerLoginItem() }
                    .disabled(model.loginItemStatus == .enabled)
                Button("取消自启") {
                    Task { await model.unregisterLoginItem() }
                }
                .disabled(model.loginItemStatus != .enabled && model.loginItemStatus != .requiresApproval)
            }
        }
    }
    #endif

    private var tunAndElevationSection: some View {
        Section("TUN") {
            #if os(macOS)
            Picker("接管方式", selection: $model.backend) {
                ForEach(AppleTunnelBackend.allCases, id: \.self) { item in
                    Text(item.displayName).tag(item)
                }
            }
            Toggle("附加 HTTP 代理", isOn: $model.hostConfig.desktop.tunHttpProxyEnabled)
            if model.hostConfig.desktop.tunHttpProxyEnabled {
                let effective = AppleTunnelHttpProxyConfig.fromHostConfig(model.hostConfig)
                LabeledContent("代理目标", value: effective.map { "\($0.host):\($0.port)" } ?? "地址无效")
                    .font(.caption.monospacedDigit())
            }
            #endif
            Toggle("自动网卡", isOn: $model.hostConfig.autoDetectInterface)
            #if os(macOS)
            Toggle("进程识别", isOn: $model.hostConfig.findProcess)
            #endif

            Stepper(value: $model.hostConfig.workers, in: 1...64) {
                LabeledContent("并发线程", value: "\(model.hostConfig.workers)")
                    .monospacedDigit()
            }

            #if os(iOS)
            Stepper(
                value: $model.hostConfig.maxEmittedOutbounds,
                in: 64...AppleHostConfig.maxIOSMaxEmittedOutbounds,
                step: 64
            ) {
                LabeledContent("节点上限", value: "\(model.hostConfig.maxEmittedOutbounds)")
                    .monospacedDigit()
            }
            #endif

            #if os(macOS)
            Picker("授权方式", selection: $model.tunElevationMode) {
                ForEach(TunElevationMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            if model.showDaemonManagementControls {
                LabeledContent("后台服务", value: model.daemonState.summaryText)
                HStack {
                    if model.tunElevationMode == .persistentDaemon {
                        Button("启用服务") { model.registerDaemon() }
                            .disabled(model.daemonState == .enabled)
                    }
                    Button("停用服务") {
                        Task { await model.unregisterDaemon() }
                    }
                    .disabled(!model.daemonState.isRegisteredOrPending)
                }
            }
            #endif
        }
    }

    private var controlApiAndKeychainSection: some View {
        Section("控制") {
            TextField("控制地址", text: $model.hostConfig.controlHttpListen)
                .font(.body.monospaced())
            LabeledContent("密钥", value: model.hasStoredBearerToken ? "已保存" : "未配置")
            HStack(spacing: 8) {
                SecureField("密钥…", text: $bearerTokenDraft)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        let trimmed = bearerTokenDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        model.saveBearerToken(trimmed)
                        bearerTokenDraft = ""
                    }
                Button("保存") {
                    model.saveBearerToken(bearerTokenDraft)
                    bearerTokenDraft = ""
                }
                .disabled(bearerTokenDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
                if model.hasStoredBearerToken {
                    Button("清除", role: .destructive) {
                        model.clearBearerToken()
                    }
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #endif
                }
            }
        }
    }
}
#endif
