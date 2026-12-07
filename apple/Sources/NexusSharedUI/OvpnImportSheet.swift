#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge
#if canImport(UniformTypeIdentifiers)
import UniformTypeIdentifiers
#endif

/// Cross-platform `.ovpn` text & file import modal (macOS 14 + iOS 17, zero AppKit leaks).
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
    @Environment(\.colorSchemeContrast) private var contrast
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
        let increased = contrast == .increased

        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    TextField("节点名称", text: $nameInput)
                        .textFieldStyle(.roundedBorder)
                    #if canImport(UniformTypeIdentifiers)
                    Button {
                        showFileImporter = true
                    } label: {
                        Label(isReadingFile ? "读取中…" : "选择 .ovpn 文件", systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #endif
                    .disabled(isReadingFile)
                    #endif
                }

                Text("OpenVPN (.ovpn) 配置")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                TextEditor(text: $rawText)
                    .font(.caption.monospaced())
                    .frame(minHeight: 180)
                    .padding(6)
                    .background(theme.wellSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(
                                increased ? theme.strongBorder : theme.hairlineBorder,
                                lineWidth: increased ? 1.5 : 1
                            )
                    )

                if let fileReadError {
                    Label(fileReadError, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(theme.danger)
                }

                if let previewResult {
                    switch previewResult {
                    case .success(let res):
                        let ob = res.outbound
                        VStack(alignment: .leading, spacing: 3) {
                            Label(
                                "\(ob.node.server):\(ob.node.port) · \(ob.node.extra.ovpnTransport.uppercased()) · \(ob.node.extra.ovpnCipher)",
                                systemImage: "checkmark.circle.fill"
                            )
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(theme.signalEmerald)
                            if res.hasInlineCa || res.hasInlineClientCert || res.tlsAuthMode != "none" {
                                Text("内联凭据：\(res.hasInlineCa ? "CA " : "")\(res.hasInlineClientCert ? "mTLS " : "")\(res.tlsAuthMode != "none" ? res.tlsAuthMode : "")")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    case .failure(let err):
                        Label(err.localizedDescription, systemImage: "xmark.octagon.fill")
                            .font(.caption)
                            .foregroundStyle(theme.danger)
                    }
                }
            }
            .padding()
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
        .frame(minWidth: 500, minHeight: 380)
        #endif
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
