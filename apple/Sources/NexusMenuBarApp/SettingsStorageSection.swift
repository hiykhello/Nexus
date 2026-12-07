#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI
#if os(macOS)
import AppKit
#endif

/// Platform-appropriate Storage & Paths section (`docs/platform/cross-platform-os-boundaries.md` §3.4, §3.5, §4):
/// - macOS: inspect isolated `NexusDesktop` paths, Reveal in Finder, non-sandboxed overrides + Reset to Default.
/// - iOS: App Group storage breakdown, Clear Cache, Backup Export/Import — ZERO Core binary path setting.
struct SettingsStorageSection: View {
    @Bindable var model: NexusAppModel
    @State private var draftDataDir: String = ""
    @State private var draftCacheDir: String = ""
    @State private var draftLogsDir: String = ""
    @State private var draftCoreBinary: String = ""
    @State private var showImportBackupSheet: Bool = false
    @State private var backupJSONInput: String = ""
    @State private var showBackupCopied: Bool = false
    @State private var reentryDraftValues: [String: String] = [:]

    var body: some View {
        Section("存储与数据") {
            storageUsageRows
            #if os(macOS)
            macOSResolvedPathsRows
            if model.resolvedPaths.supportsPathOverrides {
                macOSPathOverrideControls
            }
            #endif
            storageActionButtons
                .sheet(
                    isPresented: Binding(
                        get: { model.pendingBackupRestore != nil },
                        set: { presented in
                            if !presented {
                                reentryDraftValues = [:]
                                model.cancelPendingBackupRestore()
                            }
                        }
                    )
                ) {
                    credentialReentrySheet
                }
            HStack {
                LabeledContent("应用内存", value: String(format: "%.1f MiB", model.residentMemoryMiB))
                    .font(.caption.monospacedDigit())
                Spacer()
                Text("Nexus \(NexusAppModel.appVersionLabel)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .onAppear { syncOverrideDrafts() }
        .onChange(of: model.pathOverrides) { _, _ in syncOverrideDrafts() }
        .task(id: showBackupCopied) {
            guard showBackupCopied else { return }
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            showBackupCopied = false
        }
        .sheet(isPresented: $showImportBackupSheet) {
            NavigationStack {
                VStack(alignment: .leading, spacing: 10) {
                    TextEditor(text: $backupJSONInput)
                        .font(.caption.monospaced())
                        .frame(minHeight: 200)
                }
                .padding()
                .navigationTitle("导入备份")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showImportBackupSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("导入") {
                            let payload = backupJSONInput
                            showImportBackupSheet = false
                            Task {
                                await model.importWorkspaceBackupJSON(payload)
                            }
                        }
                        .disabled(backupJSONInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            #if os(macOS)
            .frame(minWidth: 460, minHeight: 300)
            #endif
        }
    }

    private var credentialReentrySheet: some View {
        let pendingFields = model.pendingBackupRestore?.unresolvedRedactedFields ?? []
        return NavigationStack {
            Form {
                Section("补全凭据") {
                    ForEach(pendingFields) { rec in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(rec.displayName) · \(NexusDisplayCopy.redactedFieldTitle(rec.field))")
                                .font(.caption.weight(.semibold))
                            let binding = Binding<String>(
                                get: { reentryDraftValues[rec.id] ?? "" },
                                set: { reentryDraftValues[rec.id] = $0 }
                            )
                            if rec.field == "custom_kdl" || rec.field == "kdl" {
                                TextEditor(text: binding)
                                    .font(.caption.monospaced())
                                    .frame(minHeight: 80)
                            } else if rec.field == "url" || rec.field.hasPrefix("more_urls.") {
                                TextField("输入完整订阅链接", text: binding)
                                    .font(.caption.monospaced())
                            } else {
                                SecureField("输入凭据值", text: binding)
                                    .font(.caption.monospaced())
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("补全恢复凭据")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        reentryDraftValues = [:]
                        model.cancelPendingBackupRestore()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成恢复") {
                        let submitted = reentryDraftValues
                        Task {
                            await model.completePendingBackupRestore(reenteredValues: submitted)
                            if model.pendingBackupRestore == nil {
                                reentryDraftValues = [:]
                            }
                        }
                    }
                    .disabled(pendingFields.contains { (reentryDraftValues[$0.id] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 340)
        #endif
    }

    @ViewBuilder
    private var storageUsageRows: some View {
        LabeledContent("数据占用", value: NexusByteFormat.bytes(model.storageBreakdown.dataBytes))
            .font(.caption.monospacedDigit())
        LabeledContent("缓存占用", value: NexusByteFormat.bytes(model.storageBreakdown.cacheBytes))
            .font(.caption.monospacedDigit())
        LabeledContent("日志占用", value: NexusByteFormat.bytes(model.storageBreakdown.logsBytes))
            .font(.caption.monospacedDigit())
        LabeledContent("总计", value: NexusByteFormat.bytes(model.storageBreakdown.totalBytes))
            .font(.caption.weight(.semibold).monospacedDigit())
    }

    #if os(macOS)
    @ViewBuilder
    private var macOSResolvedPathsRows: some View {
        pathRow(title: "数据目录", url: model.resolvedPaths.dataDir)
        pathRow(title: "缓存目录", url: model.resolvedPaths.cacheDir)
        pathRow(title: "日志目录", url: model.resolvedPaths.logDir)
        if let corePath = model.resolvedPaths.coreBinaryPath {
            pathRow(title: "核心路径", url: URL(fileURLWithPath: corePath))
        }
    }

    private func pathRow(title: String, url: URL) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(url.path)
                    .font(.caption2.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            Button("在访达中显示") {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    @ViewBuilder
    private var macOSPathOverrideControls: some View {
        TextField("自定义数据目录", text: $draftDataDir)
            .font(.caption.monospaced())
        TextField("自定义缓存目录", text: $draftCacheDir)
            .font(.caption.monospaced())
        TextField("自定义日志目录", text: $draftLogsDir)
            .font(.caption.monospaced())
        TextField("自定义核心路径", text: $draftCoreBinary)
            .font(.caption.monospaced())
        HStack(spacing: 8) {
            Button("应用路径") {
                let overrides = ApplePathOverrides(
                    coreBinaryPath: draftCoreBinary.trimmingCharacters(in: .whitespacesAndNewlines),
                    dataDir: draftDataDir.trimmingCharacters(in: .whitespacesAndNewlines),
                    cacheDir: draftCacheDir.trimmingCharacters(in: .whitespacesAndNewlines),
                    logDir: draftLogsDir.trimmingCharacters(in: .whitespacesAndNewlines)
                )
                Task { await model.applyPathOverrides(overrides) }
            }
            .buttonStyle(.bordered)
            Button("恢复默认") {
                Task { await model.resetPathOverridesToDefault() }
            }
            .buttonStyle(.bordered)
            .disabled(model.pathOverrides.isDefault)
        }
    }
    #endif

    private var storageActionButtons: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) {
                storageActionButtonList(fullWidth: false)
            }
            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 8),
                    GridItem(.flexible(), spacing: 8),
                ],
                spacing: 8
            ) {
                storageActionButtonList(fullWidth: true)
            }
        }
    }

    @ViewBuilder
    private func storageActionButtonList(fullWidth: Bool) -> some View {
        Button {
            Task { await model.clearLocalCache() }
        } label: {
            Text("清理缓存")
                .frame(maxWidth: fullWidth ? .infinity : nil)
        }
        .buttonStyle(.bordered)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif

        Button {
            Task { await model.compactDatabase() }
        } label: {
            Text("回收内存")
                .frame(maxWidth: fullWidth ? .infinity : nil)
        }
        .buttonStyle(.bordered)
        .disabled(model.isStorageBlocked)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif

        Button {
            if let json = model.exportWorkspaceBackupJSON() {
                NexusByteFormat.copyToClipboard(json)
                showBackupCopied = true
            }
        } label: {
            Text(showBackupCopied ? "已复制备份" : "导出备份")
                .frame(maxWidth: fullWidth ? .infinity : nil)
        }
        .buttonStyle(.bordered)
        .disabled(model.isStorageBlocked)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif

        Button {
            backupJSONInput = ""
            showImportBackupSheet = true
        } label: {
            Text("导入备份")
                .frame(maxWidth: fullWidth ? .infinity : nil)
        }
        .buttonStyle(.bordered)
        .disabled(model.isStorageBlocked)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private func syncOverrideDrafts() {
        draftDataDir = model.pathOverrides.dataDir
        draftCacheDir = model.pathOverrides.cacheDir
        draftLogsDir = model.pathOverrides.logDir
        draftCoreBinary = model.pathOverrides.coreBinaryPath
    }
}
#endif
