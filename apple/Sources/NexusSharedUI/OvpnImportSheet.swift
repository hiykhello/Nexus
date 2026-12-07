#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge
#if canImport(UniformTypeIdentifiers)
import UniformTypeIdentifiers
#endif

/// FlClash Bento cross-platform `.ovpn` text & file import modal (`26pt` Bento sheet,
/// `18pt` `wellSurface` inset editor, capsule credential preview badges).
public struct OvpnImportSheet: View {
    public let onImport: (String, String?) -> Void
    public let onCancel: () -> Void

    @State private var nameInput: String = ""
    @State private var rawText: String = ""
    @State private var showFileImporter: Bool = false
    @State private var isReadingFile: Bool = false
    @State private var fileReadGeneration: UInt64 = 0
    @State private var fileReadTask: Task<Void, Never>?
    @State private var fileReadError: String?
    @Environment(\.nexusTheme) private var theme

    public init(
        onImport: @escaping (String, String?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.onImport = onImport
        self.onCancel = onCancel
    }

    #if canImport(UniformTypeIdentifiers)
    private static var allowedOvpnTypes: [UTType] {
        var types: [UTType] = [.plainText, .data]
        if let ovpn = UTType(filenameExtension: "ovpn") {
            types.insert(ovpn, at: 0)
        }
        return types
    }
    #endif

    private func computePreviewResult() -> Result<OvpnImportResult, Error>? {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return Result {
            try OvpnImportParser.parse(trimmed, suggestedName: nameInput.isEmpty ? nil : nameInput)
        }
    }

    public var body: some View {
        let previewResult = computePreviewResult()
        let canImport: Bool = {
            if case .success = previewResult { return true }
            return false
        }()

        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 8) {
                        TextField("配置名称（可选）", text: $nameInput)
                            .textFieldStyle(.plain)
                            .font(.subheadline)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(theme.wellSurface, in: Capsule())

                        #if canImport(UniformTypeIdentifiers)
                        Button {
                            showFileImporter = true
                        } label: {
                            Label(isReadingFile ? "读取中…" : "选择文件", systemImage: "folder")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.accentText)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .disabled(isReadingFile)
                        #endif
                    }

                    NexusBentoInsetGroup(padding: 10) {
                        Text("粘贴 .ovpn 配置文件内容")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        TextEditor(text: $rawText)
                            .font(.caption.monospaced())
                            .scrollContentBackground(.hidden)
                            .frame(minHeight: 180)
                    }

                    if let fileReadError {
                        statusBanner(message: fileReadError, isError: true)
                    }

                    if let previewResult {
                        previewCard(previewResult)
                    }
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
            .navigationTitle("导入 .ovpn")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        fileReadGeneration &+= 1
                        fileReadTask?.cancel()
                        fileReadTask = nil
                        isReadingFile = false
                        onCancel()
                    }
                    .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        onImport(rawText, nameInput.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canImport || isReadingFile)
                }
            }
            .onDisappear {
                fileReadTask?.cancel()
                fileReadTask = nil
            }
            #if canImport(UniformTypeIdentifiers)
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: Self.allowedOvpnTypes
            ) { result in
                handlePickedFile(result)
            }
            #endif
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 420)
        #endif
    }

    @ViewBuilder
    private func previewCard(_ result: Result<OvpnImportResult, Error>) -> some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        switch result {
        case .success(let res):
            let ob = res.outbound
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(theme.signalEmerald)
                    Text("\(ob.node.server):\(ob.node.port)")
                        .font(.caption.weight(.bold).monospacedDigit())
                        .foregroundStyle(Color.primary)
                    Spacer(minLength: 4)
                    NexusCapsuleBadge(ob.node.extra.ovpnTransport.uppercased(), tint: theme.signalEmerald, fill: theme.cardSurface)
                    NexusCapsuleBadge(ob.node.extra.ovpnCipher, tint: theme.secondaryInk, fill: theme.cardSurface)
                }
                if res.hasInlineCa || res.hasInlineClientCert || res.tlsAuthMode != "none" {
                    HStack(spacing: 6) {
                        Text("内联凭据")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(theme.secondaryInk)
                        if res.hasInlineCa {
                            NexusCapsuleBadge("CA", tint: theme.accentText, fill: theme.cardSurface)
                        }
                        if res.hasInlineClientCert {
                            NexusCapsuleBadge("mTLS", tint: theme.accentText, fill: theme.cardSurface)
                        }
                        if res.tlsAuthMode != "none" {
                            NexusCapsuleBadge(res.tlsAuthMode, tint: theme.accentText, fill: theme.cardSurface)
                        }
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(theme.signalEmerald.opacity(theme.pillFillOpacity), in: shape)
        case .failure(let err):
            statusBanner(message: err.localizedDescription, isError: true)
        }
    }

    private func statusBanner(message: String, isError: Bool) -> some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
        let tint = isError ? theme.danger : theme.signalEmerald
        return Label(message, systemImage: isError ? "xmark.octagon.fill" : "checkmark.circle.fill")
            .font(.caption.weight(.medium))
            .foregroundStyle(tint)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(tint.opacity(theme.pillFillOpacity), in: shape)
    }

    @MainActor
    private func handlePickedFile(_ result: Result<URL, Error>) {
        fileReadTask?.cancel()
        fileReadTask = nil
        fileReadError = nil
        fileReadGeneration &+= 1
        let gen = fileReadGeneration
        switch result {
        case .success(let url):
            isReadingFile = true
            let suggestedFromURL = url.deletingPathExtension().lastPathComponent
            fileReadTask = Task { @MainActor in
                do {
                    let reader = Task.detached(priority: .userInitiated) {
                        try OvpnImportParser.readBoundedFile(at: url, maxBytes: OvpnImportParser.maxInputBytes)
                    }
                    let content = try await withTaskCancellationHandler {
                        try await reader.value
                    } onCancel: {
                        reader.cancel()
                    }
                    guard !Task.isCancelled, fileReadGeneration == gen else { return }
                    isReadingFile = false
                    rawText = content
                    if nameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        nameInput = suggestedFromURL
                    }
                } catch is CancellationError {
                    if fileReadGeneration == gen { isReadingFile = false }
                } catch {
                    guard !Task.isCancelled, fileReadGeneration == gen else { return }
                    isReadingFile = false
                    fileReadError = "读取文件失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                }
            }
        case .failure(let err):
            isReadingFile = false
            fileReadError = "选择文件失败：\(NexusDisplayCopy.friendlyErrorMessage(err))"
        }
    }
}
#endif
