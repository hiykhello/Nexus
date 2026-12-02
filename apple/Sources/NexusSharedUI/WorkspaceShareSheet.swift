#if canImport(SwiftUI)
import Foundation
import SwiftUI

/// Idiomatic macOS/iOS share-link import modal wrapped in `NavigationStack`.
internal struct ShareLinkImportSheet: View {
    @Binding var shareLinkInput: String
    let onCancel: () -> Void
    let onImport: (String) -> Void
    @FocusState private var isLinkFieldFocused: Bool

    private var trimmedInput: String {
        shareLinkInput.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                TextField("粘贴节点链接…", text: $shareLinkInput)
                    .textFieldStyle(.roundedBorder)
                    .focused($isLinkFieldFocused)
                    .onSubmit {
                        if !trimmedInput.isEmpty { onImport(shareLinkInput) }
                    }
                    .accessibilityLabel("节点链接")
                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("导入节点")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        onImport(shareLinkInput)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(trimmedInput.isEmpty)
                }
            }
            .onAppear {
                isLinkFieldFocused = true
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 150)
        #endif
    }
}
#endif
