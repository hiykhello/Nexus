#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Cross-platform Settings screen using native `.formStyle(.grouped)`, standardized platform
/// Storage controls (`SettingsStorageSection`), and collapsed Advanced + Raw Config (`SettingsAdvancedSection`).
struct SettingsView: View {
    @Bindable var model: NexusAppModel
    var includeInboundsAndTun: Bool = true
    @State private var bearerTokenDraft: String = ""
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    var body: some View {
        ScrollViewReader { proxy in
            Form {
                if model.effectiveRestartRequired {
                    Section {
                        RuntimeHealthNoticeBanner(
                            restartRequired: true,
                            restartReasons: model.effectiveRestartReasons,
                            components: model.runtimeComponents,
                            onRestartCore: { Task { await model.restartService() } }
                        )
                    }
                    #if os(iOS)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    #endif
                }
                appearanceThemeSection
                    #if os(iOS)
                    .listRowBackground(theme.cardSurface)
                    #endif
                if includeInboundsAndTun {
                    #if os(macOS)
                    SettingsLocalInboundsSection(model: model)
                    #endif
                    SettingsTunSection(model: model)
                        #if os(iOS)
                        .listRowBackground(theme.cardSurface)
                        #endif
                }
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
            .task(id: model.pendingSettingsAnchor) {
                guard let anchor = model.pendingSettingsAnchor else { return }
                await Task.yield()
                guard !Task.isCancelled else { return }
                let targetAnchor = UnitPoint(x: 0.5, y: 0.1)
                if reduceMotion {
                    proxy.scrollTo(anchor, anchor: targetAnchor)
                } else {
                    withAnimation(.easeOut(duration: 0.22)) {
                        proxy.scrollTo(anchor, anchor: targetAnchor)
                    }
                }
                model.pendingSettingsAnchor = nil
            }
        }
    }

    private var appearanceThemeSection: some View {
        Section(nxL("外观", "Appearance", isEnglish: isEn)) {
            Picker(nxL("主题", "Theme", isEnglish: isEn), selection: Binding(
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

            Picker(nxL("语言", "Language", isEnglish: isEn), selection: Binding(
                get: { model.appLanguage },
                set: { model.setAppLanguage($0) }
            )) {
                ForEach(NexusAppLanguage.allCases) { lang in
                    Text(lang.displayTitle).tag(lang)
                }
            }
            .pickerStyle(.segmented)
            #if os(iOS)
            .sensoryFeedback(.selection, trigger: model.appLanguage)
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
            LabeledContent("切换视图", value: "⌘1 – ⌘8")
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
