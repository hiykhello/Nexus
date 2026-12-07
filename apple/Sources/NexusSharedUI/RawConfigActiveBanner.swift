#if canImport(SwiftUI)
import Foundation
import SwiftUI

/// Compact top-level banner shown ONLY when `active_config_mode == "raw_config:<id>"`.
/// Zero mention of raw config / KDL appears anywhere in normal workspace mode.
public struct RawConfigActiveBanner: View {
    public let configName: String
    public let onExit: () -> Void
    @Environment(\.nexusTheme) private var theme

    public init(configName: String, onExit: @escaping () -> Void) {
        self.configName = configName
        self.onExit = onExit
    }

    public var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "doc.text.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.warning)
                .accessibilityHidden(true)
            Text("原始配置 · \(configName)")
                .font(.caption.weight(.semibold))
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 4)
            Button("退出", action: onExit)
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #else
                .controlSize(.small)
                #endif
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(theme.warning.opacity(theme.pillFillOpacity), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(theme.warning.opacity(0.35), lineWidth: 0.75)
        )
    }
}
#endif
