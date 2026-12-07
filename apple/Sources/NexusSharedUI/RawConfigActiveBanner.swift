#if canImport(SwiftUI)
import Foundation
import SwiftUI

/// Compact FlClash Bento top-level banner shown ONLY when `active_config_mode == "raw_config:<id>"`.
/// Zero mention of raw config / KDL appears anywhere in normal workspace mode.
public struct RawConfigActiveBanner: View {
    public let configName: String
    public let onExit: () -> Void
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(configName: String, onExit: @escaping () -> Void) {
        self.configName = configName
        self.onExit = onExit
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.modeBar, style: .continuous)
        let increased = contrast == .increased

        HStack(spacing: 10) {
            Image(systemName: "doc.text.fill")
                .font(.caption.weight(.bold))
                .foregroundStyle(theme.warning)
                .frame(width: 26, height: 26)
                .background(theme.warning.opacity(theme.pillFillOpacity), in: Circle())
                .accessibilityHidden(true)

            NexusCapsuleBadge("原始配置", tint: theme.warning, fill: theme.warning.opacity(theme.pillFillOpacity))

            Text(configName)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 4)

            Button(action: onExit) {
                Text("退出")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.warning)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(theme.cardSurface, in: Capsule())
                    .overlay(
                        Capsule().strokeBorder(
                            theme.warning.opacity(increased ? 0.65 : 0.35),
                            lineWidth: increased ? 1.25 : 0.75
                        )
                    )
            }
            .buttonStyle(NexusPillButtonStyle())
            .accessibilityLabel("退出原始配置模式")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(
            ZStack {
                shape.fill(theme.cardSurface)
                shape.fill(theme.warning.opacity(theme.pillFillOpacity))
            }
        )
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                theme.warning.opacity(increased ? 0.65 : 0.35),
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }
}
#endif
