#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI
#if os(macOS)
import AppKit
#endif

/// FlClash Bento-harmonized Storage & Paths section (`docs/platform/cross-platform-os-boundaries.md` §3.4, §3.5, §4):
/// - `18pt` `wellSurface` inset breakdown & path groups with capsule action pills
/// - `26pt` Bento backup import & credential reentry modal sheets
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
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section("存储") {
            storageUsageCard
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
            HStack(spacing: 8) {
                NexusCapsuleBadge(
                    String(format: "内存 %.1f MiB", model.residentMemoryMiB),
                    tint: theme.secondaryInk,
                    fill: theme.wellSurface
                )
                Spacer()
                NexusCapsuleBadge(
                    "Nexus \(NexusAppModel.appVersionLabel)",
                    tint: theme.accentText,
                    fill: theme.accentFill.opacity(theme.pillFillOpacity)
                )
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
            importBackupSheet
        }
    }

    private var importBackupSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    NexusBentoInsetGroup(padding: 12) {
                        Text("粘贴工作区备份 JSON")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        TextEditor(text: $backupJSONInput)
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
            .navigationTitle("导入备份")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showImportBackupSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        let payload = backupJSONInput
                        showImportBackupSheet = false
                        Task { await model.importWorkspaceBackupJSON(payload) }
                    }
                    .disabled(backupJSONInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 340)
        #endif
    }

    private var credentialReentrySheet: some View {
        let pendingFields = model.pendingBackupRestore?.unresolvedRedactedFields ?? []
        return NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 8) {
                            Text("补全敏感凭据")
                                .font(.headline.weight(.bold))
                            NexusCapsuleBadge("\(pendingFields.count) 项", tint: theme.warning, fill: theme.warning.opacity(theme.pillFillOpacity))
                        }

                        ForEach(pendingFields) { rec in
                            NexusBentoInsetGroup(padding: 12) {
                                HStack(spacing: 6) {
                                    Text(rec.displayName)
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(Color.primary)
                                    NexusCapsuleBadge(
                                        NexusDisplayCopy.redactedFieldTitle(rec.field),
                                        tint: theme.accentText,
                                        fill: theme.accentFill.opacity(theme.pillFillOpacity)
                                    )
                                }
                                let binding = Binding<String>(
                                    get: { reentryDraftValues[rec.id] ?? "" },
                                    set: { reentryDraftValues[rec.id] = $0 }
                                )
                                if rec.field == "custom_kdl" || rec.field == "kdl" {
                                    TextEditor(text: binding)
                                        .font(.caption.monospaced())
                                        .scrollContentBackground(.hidden)
                                        .frame(minHeight: 80)
                                        .padding(8)
                                        .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                } else if rec.field == "url" || rec.field.hasPrefix("more_urls.") {
                                    TextField("订阅链接", text: binding)
                                        .textFieldStyle(.plain)
                                        .font(.caption.monospaced())
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 8)
                                        .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                } else {
                                    SecureField("凭据", text: binding)
                                        .textFieldStyle(.plain)
                                        .font(.caption.monospaced())
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 8)
                                        .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                }
                            }
                        }
                    }
                    .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                }
                .padding()
            }
            .background(theme.canvasBackground)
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
        .frame(minWidth: 500, minHeight: 380)
        #endif
    }

    private var storageUsageCard: some View {
        let breakdown = model.storageBreakdown
        let total = max(1, breakdown.totalBytes)
        return NexusBentoInsetGroup(padding: 12) {
            HStack(spacing: 12) {
                storageMetricTile("数据", bytes: breakdown.dataBytes, tint: theme.accentText)
                storageMetricTile("缓存", bytes: breakdown.cacheBytes, tint: theme.warning)
                storageMetricTile("日志", bytes: breakdown.logsBytes, tint: theme.rxLine)
                storageMetricTile("总计", bytes: breakdown.totalBytes, tint: Color.primary)
            }
            Canvas { context, size in
                guard size.width > 0, size.height > 0 else { return }
                context.fill(Path(roundedRect: CGRect(origin: .zero, size: size), cornerRadius: 4), with: .color(theme.insetSurface))
                let segments: [(UInt64, Color)] = [
                    (breakdown.dataBytes, theme.accentFill),
                    (breakdown.cacheBytes, theme.warning),
                    (breakdown.logsBytes, theme.rxLine),
                ]
                var x: CGFloat = 0
                for (bytes, color) in segments where bytes > 0 {
                    let remaining = size.width - x
                    guard remaining > 0 else { break }
                    let w = min(remaining, max(4, size.width * CGFloat(Double(bytes) / Double(total))))
                    context.fill(Path(CGRect(x: x, y: 0, width: w, height: size.height)), with: .color(color))
                    x += w
                }
            }
            .frame(height: 8)
            .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
            .accessibilityHidden(true)
        }
    }

    private func storageMetricTile(_ title: String, bytes: UInt64, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
            Text(NexusByteFormat.bytes(bytes))
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(tint)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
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
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                Text(url.path)
                    .font(.caption2.monospaced())
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            Button {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            } label: {
                Label("访达", systemImage: "folder")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.accentText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            theme.wellSurface,
            in: RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        )
    }

    private var macOSPathOverrideControls: some View {
        NexusBentoInsetGroup(padding: 12) {
            Text("自定义路径覆盖")
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
            overrideInput("数据目录", text: $draftDataDir)
            overrideInput("缓存目录", text: $draftCacheDir)
            overrideInput("日志目录", text: $draftLogsDir)
            overrideInput("核心路径", text: $draftCoreBinary)
            HStack(spacing: 8) {
                storageActionPill("应用路径", systemImage: "checkmark", accent: true, disabled: false, fullWidth: false) {
                    let overrides = ApplePathOverrides(
                        coreBinaryPath: draftCoreBinary.trimmingCharacters(in: .whitespacesAndNewlines),
                        dataDir: draftDataDir.trimmingCharacters(in: .whitespacesAndNewlines),
                        cacheDir: draftCacheDir.trimmingCharacters(in: .whitespacesAndNewlines),
                        logDir: draftLogsDir.trimmingCharacters(in: .whitespacesAndNewlines)
                    )
                    Task { await model.applyPathOverrides(overrides) }
                }
                storageActionPill("恢复默认", systemImage: "arrow.uturn.backward", accent: false, disabled: model.pathOverrides.isDefault, fullWidth: false) {
                    Task { await model.resetPathOverridesToDefault() }
                }
            }
        }
    }

    private func overrideInput(_ label: String, text: Binding<String>) -> some View {
        TextField(label, text: text)
            .textFieldStyle(.plain)
            .font(.caption.monospaced())
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
    #endif

    private var storageActionButtons: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { storageActionButtonList(fullWidth: false) }
            LazyVGrid(
                columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)],
                spacing: 8
            ) {
                storageActionButtonList(fullWidth: true)
            }
        }
    }

    @ViewBuilder
    private func storageActionButtonList(fullWidth: Bool) -> some View {
        storageActionPill("清理缓存", systemImage: "trash", accent: false, disabled: false, fullWidth: fullWidth) {
            Task { await model.clearLocalCache() }
        }
        storageActionPill("回收内存", systemImage: "memorychip", accent: false, disabled: model.isStorageBlocked, fullWidth: fullWidth) {
            Task { await model.compactDatabase() }
        }
        storageActionPill(
            showBackupCopied ? "已复制备份" : "导出备份",
            systemImage: showBackupCopied ? "checkmark" : "square.and.arrow.up",
            accent: showBackupCopied,
            disabled: model.isStorageBlocked,
            fullWidth: fullWidth
        ) {
            if let json = model.exportWorkspaceBackupJSON() {
                NexusByteFormat.copyToClipboard(json)
                showBackupCopied = true
            }
        }
        storageActionPill("导入备份", systemImage: "square.and.arrow.down", accent: true, disabled: model.isStorageBlocked, fullWidth: fullWidth) {
            backupJSONInput = ""
            showImportBackupSheet = true
        }
    }

    private func storageActionPill(
        _ title: String,
        systemImage: String,
        accent: Bool,
        disabled: Bool,
        fullWidth: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(disabled ? theme.secondaryInk : (accent ? theme.accentText : Color.primary))
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(maxWidth: fullWidth ? .infinity : nil)
                .background(
                    accent && !disabled ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.wellSurface,
                    in: Capsule()
                )
        }
        .buttonStyle(NexusPillButtonStyle())
        .disabled(disabled)
    }

    private func syncOverrideDrafts() {
        draftDataDir = model.pathOverrides.dataDir
        draftCacheDir = model.pathOverrides.cacheDir
        draftLogsDir = model.pathOverrides.logDir
        draftCoreBinary = model.pathOverrides.coreBinaryPath
    }
}
#endif
