#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Concentric `OutboundModeBar` (`regular`: `16pt -> 12pt -> 9pt`; `compact`: `12pt -> 9pt`):
/// hosts `规则 | 全局 | 直连` concentric pill buttons with solid primary active fill.
public struct OutboundModeBar: View {
    public let outboundMode: String
    public let compact: Bool
    public let onSelectMode: (String) -> Void

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    public init(
        outboundMode: String,
        compact: Bool = false,
        onSelectMode: @escaping (String) -> Void
    ) {
        self.outboundMode = outboundMode
        self.compact = compact
        self.onSelectMode = onSelectMode
    }

    private var normalizedMode: String {
        let lower = outboundMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "global" { return "global" }
        if lower == "direct" { return "direct" }
        return "rule"
    }

    public var body: some View {
        let increased = contrast == .increased
        let hideLeadingTitle = compact || dynamicTypeSize.isAccessibilitySize

        Group {
            if compact {
                let wellShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
                modeButtonsRow
                    .padding(3)
                    .background(theme.wellSurface, in: wellShape)
                    .overlay(
                        wellShape.strokeBorder(
                            increased ? theme.strongBorder : theme.hairlineBorder,
                            lineWidth: increased ? 1.5 : 0.75
                        )
                    )
            } else {
                let outerShape = RoundedRectangle(cornerRadius: NexusCornerRadius.modeBar, style: .continuous)
                let trackShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
                HStack(spacing: 14) {
                    if !hideLeadingTitle {
                        HStack(spacing: 7) {
                            Image(systemName: "slider.horizontal.3")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                                .accessibilityHidden(true)
                            Text("出站模式")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                                .lineLimit(1)
                        }
                        .padding(.leading, 10)
                    }

                    modeButtonsRow
                        .padding(3)
                        .background(theme.wellSurface, in: trackShape)
                        .frame(maxWidth: .infinity)
                }
                .padding(4)
                .background(theme.cardSurface, in: outerShape)
                .overlay(
                    outerShape.strokeBorder(
                        increased ? theme.strongBorder : theme.hairlineBorder,
                        lineWidth: increased ? 1.5 : 0.75
                    )
                )
            }
        }
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: normalizedMode)
        #endif
    }

    private var modeButtonsRow: some View {
        HStack(spacing: 3) {
            modeButton(mode: "rule", title: "规则", systemImage: "list.bullet.rectangle")
            modeButton(mode: "global", title: "全局", systemImage: "globe")
            modeButton(mode: "direct", title: "直连", systemImage: "arrow.up.right")
        }
    }

    private func modeButton(mode: String, title: String, systemImage: String) -> some View {
        let isSelected = normalizedMode == mode
        let hideIcon = dynamicTypeSize.isAccessibilitySize
        return Button {
            guard normalizedMode != mode else { return }
            onSelectMode(mode)
        } label: {
            HStack(spacing: 6) {
                if !hideIcon {
                    Image(systemName: systemImage)
                        .font(.caption.weight(.semibold))
                        .accessibilityHidden(true)
                }
                Text(title)
                    .font(.subheadline.weight(isSelected ? .bold : .semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .frame(maxWidth: .infinity)
            #if os(iOS)
            .frame(minHeight: compact ? 38 : 44)
            #else
            .frame(minHeight: compact ? 32 : 38)
            #endif
            .padding(.horizontal, 8)
        }
        .buttonStyle(
            FlClashModePillButtonStyle(
                isSelected: isSelected,
                cornerRadius: NexusCornerRadius.control
            )
        )
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityLabel("\(title)模式")
    }
}

private struct FlClashModePillButtonStyle: ButtonStyle {
    let isSelected: Bool
    let cornerRadius: CGFloat

    func makeBody(configuration: Configuration) -> some View {
        FlClashModePillButtonBody(
            configuration: configuration,
            isSelected: isSelected,
            cornerRadius: cornerRadius
        )
    }
}

private struct FlClashModePillButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let isSelected: Bool
    let cornerRadius: CGFloat

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme
    #if os(macOS)
    @State private var isHovered = false
    #endif

    private var backgroundColor: Color {
        if isSelected {
            return theme.accentFill.opacity(configuration.isPressed ? 0.88 : 1.0)
        }
        if configuration.isPressed {
            return theme.insetSurface
        }
        #if os(macOS)
        if isHovered { return theme.insetSurface.opacity(0.85) }
        #endif
        return Color.clear
    }

    private var foregroundColor: Color {
        if isSelected { return theme.accentFillInk }
        #if os(macOS)
        return isHovered ? Color.primary : theme.secondaryInk
        #else
        return theme.secondaryInk
        #endif
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        configuration.label
            .foregroundStyle(foregroundColor)
            .background(backgroundColor, in: shape)
            .contentShape(shape)
            #if os(macOS)
            .onHover { isHovered = $0 }
            #endif
            .scaleEffect((!reduceMotion && configuration.isPressed) ? 0.97 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: isSelected)
    }
}
#endif
