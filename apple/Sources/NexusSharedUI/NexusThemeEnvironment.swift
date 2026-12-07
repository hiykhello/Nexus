#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// WCAG 2.1 AA verified (`>= 4.5:1`) matte instrument color tokens for Apple macOS 14 / iOS 17
/// (`gui-flagship-spec.md` §1.2). Strictly `Sendable` with zero closures.
public struct NexusThemeTokens: Sendable, Equatable {
    public let isDark: Bool
    public let chassisBackground: Color
    public let canvasBackground: Color
    public let cardSurface: Color
    public let wellSurface: Color
    public let hoverSurface: Color
    public let hairlineBorder: Color
    public let strongBorder: Color
    public let secondaryInk: Color
    public let accentFill: Color
    public let accentFillInk: Color
    public let accentText: Color
    public let signalEmerald: Color
    public let signalEmeraldFill: Color
    public let warning: Color
    public let slowLatency: Color
    public let danger: Color
    public let rxLine: Color
    public let txLine: Color
    public let pillFillOpacity: Double

    public var meterOpacity: Double { isDark ? 0.075 : 0.055 }

    private static func color(_ rgb: NexusThemeRGB) -> Color {
        Color(red: rgb.redComponent, green: rgb.greenComponent, blue: rgb.blueComponent)
    }

    public init(spec: NexusThemePaletteSpec) {
        self.isDark = spec.isDark
        self.chassisBackground = Self.color(spec.chassisBackground)
        self.canvasBackground = Self.color(spec.canvasBackground)
        self.cardSurface = Self.color(spec.cardSurface)
        self.wellSurface = Self.color(spec.wellSurface)
        self.hoverSurface = Self.color(spec.hoverSurface)
        self.hairlineBorder = Self.color(spec.hairlineBorder)
        self.strongBorder = Self.color(spec.strongBorder)
        self.secondaryInk = Self.color(spec.secondaryInk)
        self.accentFill = Self.color(spec.accentFill)
        self.accentFillInk = Self.color(spec.accentFillInk)
        self.accentText = Self.color(spec.accentText)
        self.signalEmerald = Self.color(spec.signalEmerald)
        self.signalEmeraldFill = Self.color(spec.signalEmeraldFill)
        self.warning = Self.color(spec.warning)
        self.slowLatency = Self.color(spec.slowLatency)
        self.danger = Self.color(spec.danger)
        self.rxLine = Self.color(spec.rxLine)
        self.txLine = Self.color(spec.txLine)
        self.pillFillOpacity = spec.pillFillOpacity
    }

    /// WCAG AA verified 5-tier RTT semantic tint aligned with `GroupLatencySummary`
    /// (`< 80 ms` fast, `< 180 ms` good, `< 350 ms` mid, `>= 350 ms` slow/timeout).
    public func rttColor(latencyMs: Int64?, state: String) -> Color {
        let lower = state.lowercased()
        if lower == "down" || lower == "failed" || lower == "error" || lower == "timeout" {
            return danger
        }
        guard let ms = latencyMs, ms >= 0 else { return secondaryInk }
        if ms < 80 { return signalEmerald }
        if ms < 180 { return rxLine }
        if ms < 350 { return warning }
        return danger
    }

    /// WCAG AA verified log severity tint honoring the active instrument theme.
    public func logLevelColor(_ level: String) -> Color {
        switch level.lowercased() {
        case "error", "fatal": return danger
        case "warn", "warning": return warning
        case "info": return rxLine
        case "debug": return txLine
        default: return secondaryInk
        }
    }

    public static func obsidian(increasedContrast: Bool) -> NexusThemeTokens {
        NexusThemeTokens(spec: .obsidian(increasedContrast: increasedContrast))
    }

    public static func paper(increasedContrast: Bool) -> NexusThemeTokens {
        NexusThemeTokens(spec: .paper(increasedContrast: increasedContrast))
    }

    public static func studioAmber(increasedContrast: Bool) -> NexusThemeTokens {
        NexusThemeTokens(spec: .studioAmber(increasedContrast: increasedContrast))
    }

    public static func resolve(
        preset: NexusThemePreset,
        systemColorScheme: ColorScheme,
        increasedContrast: Bool
    ) -> NexusThemeTokens {
        switch preset {
        case .system:
            return systemColorScheme == .dark
                ? obsidian(increasedContrast: increasedContrast)
                : paper(increasedContrast: increasedContrast)
        case .obsidian:
            return obsidian(increasedContrast: increasedContrast)
        case .paper:
            return paper(increasedContrast: increasedContrast)
        case .studioAmber:
            return studioAmber(increasedContrast: increasedContrast)
        }
    }
}

public extension NexusThemePreset {
    var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .paper: return .light
        case .obsidian, .studioAmber: return .dark
        }
    }
}

private struct NexusThemeEnvironmentKey: EnvironmentKey {
    static let defaultValue = NexusThemeTokens.obsidian(increasedContrast: false)
}

public extension EnvironmentValues {
    var nexusTheme: NexusThemeTokens {
        get { self[NexusThemeEnvironmentKey.self] }
        set { self[NexusThemeEnvironmentKey.self] = newValue }
    }
}

public struct NexusThemeRootModifier: ViewModifier {
    let preset: NexusThemePreset
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    public func body(content: Content) -> some View {
        let tokens = NexusThemeTokens.resolve(
            preset: preset,
            systemColorScheme: colorScheme,
            increasedContrast: contrast == .increased
        )
        content
            .environment(\.nexusTheme, tokens)
            .tint(tokens.accentFill)
            .preferredColorScheme(preset.preferredColorScheme)
    }
}

public extension View {
    func nexusTheme(preset: NexusThemePreset) -> some View {
        modifier(NexusThemeRootModifier(preset: preset))
    }
}

/// High-contrast prominent CTA button style painting `theme.accentFillInk` over `theme.accentFill`
/// (`#14120F` dark ink on `#F59E0B` Studio Amber = `9.48:1`, `5.79:1` Obsidian, `6.47:1` Paper).
public struct NexusProminentButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        NexusProminentButtonBody(configuration: configuration)
    }
}

private struct NexusProminentButtonBody: View {
    let configuration: ButtonStyleConfiguration
    @Environment(\.nexusTheme) private var theme
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @State private var isHovered = false
    #endif

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(theme.accentFillInk.opacity(isEnabled ? 1.0 : 0.72))
            .padding(.horizontal, 12)
            #if os(iOS)
            .padding(.vertical, 10)
            .frame(minHeight: 44)
            #else
            .padding(.vertical, 6)
            #endif
            .background(
                theme.accentFill.opacity(isEnabled ? (configuration.isPressed ? 0.85 : 1.0) : 0.45),
                in: shape
            )
            #if os(macOS)
            .overlay(shape.fill(Color.white.opacity(isHovered && isEnabled ? 0.08 : 0)).allowsHitTesting(false))
            .onHover { isHovered = $0 }
            #endif
            .contentShape(shape)
            .scaleEffect((!reduceMotion && configuration.isPressed && isEnabled) ? 0.97 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.11), value: configuration.isPressed)
    }
}

/// Tactile Reduce-Motion-aware button style for interactive matte cards, transit stages, and theme swatches.
public struct NexusSurfaceButtonStyle: ButtonStyle {
    public let cornerRadius: CGFloat

    public init(cornerRadius: CGFloat = 10) {
        self.cornerRadius = cornerRadius
    }

    public func makeBody(configuration: Configuration) -> some View {
        NexusSurfaceButtonBody(configuration: configuration, cornerRadius: cornerRadius)
    }
}

private struct NexusSurfaceButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let cornerRadius: CGFloat
    @Environment(\.nexusTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @State private var isHovered = false
    #endif

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        configuration.label
            #if os(macOS)
            .overlay(
                shape.fill(isHovered ? theme.hoverSurface.opacity(0.45) : Color.clear)
                    .allowsHitTesting(false)
            )
            .onHover { isHovered = $0 }
            #endif
            .scaleEffect((!reduceMotion && configuration.isPressed) ? 0.98 : 1.0)
            .opacity(configuration.isPressed ? 0.9 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.11), value: configuration.isPressed)
    }
}

/// 4 pure-SwiftUI miniature window swatch preview cards (`0ms` instant theme apply, `>= 44pt` on iOS).
public struct ThemeSwatchPickerView: View {
    public let selected: NexusThemePreset
    public let onSelect: (NexusThemePreset) -> Void
    @Environment(\.colorScheme) private var systemScheme
    @Environment(\.colorSchemeContrast) private var contrast

    public init(selected: NexusThemePreset, onSelect: @escaping (NexusThemePreset) -> Void) {
        self.selected = selected
        self.onSelect = onSelect
    }

    private let columns = [
        GridItem(.adaptive(minimum: 112, maximum: 180), spacing: 10),
    ]

    public var body: some View {
        LazyVGrid(columns: columns, spacing: 10) {
            ForEach(NexusThemePreset.allCases) { preset in
                ThemeSwatchCard(
                    preset: preset,
                    previewTokens: NexusThemeTokens.resolve(
                        preset: preset,
                        systemColorScheme: systemScheme,
                        increasedContrast: contrast == .increased
                    ),
                    isSelected: preset == selected,
                    onTap: { onSelect(preset) }
                )
            }
        }
    }
}

private struct ThemeSwatchCard: View {
    let preset: NexusThemePreset
    let previewTokens: NexusThemeTokens
    let isSelected: Bool
    let onTap: () -> Void
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var activeTheme

    var body: some View {
        let outerShape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        let innerShape = RoundedRectangle(cornerRadius: 6, style: .continuous)
        let increased = contrast == .increased
        Button(action: onTap) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    RoundedRectangle(cornerRadius: 3, style: .continuous)
                        .fill(previewTokens.chassisBackground)
                        .frame(width: 14)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 4) {
                            Circle().fill(previewTokens.accentFill).frame(width: 6, height: 6)
                            Circle().fill(previewTokens.signalEmeraldFill).frame(width: 6, height: 6)
                            Spacer()
                        }
                        RoundedRectangle(cornerRadius: 3, style: .continuous)
                            .fill(previewTokens.cardSurface)
                            .overlay(
                                RoundedRectangle(cornerRadius: 3, style: .continuous)
                                    .strokeBorder(
                                        increased ? previewTokens.strongBorder : previewTokens.hairlineBorder,
                                        lineWidth: increased ? 1.5 : 0.75
                                    )
                            )
                    }
                    .padding(4)
                }
                .frame(height: 40)
                .background(previewTokens.canvasBackground, in: innerShape)
                .overlay(
                    innerShape.strokeBorder(
                        increased ? previewTokens.strongBorder : previewTokens.hairlineBorder,
                        lineWidth: increased ? 1.5 : 0.75
                    )
                )

                HStack(spacing: 4) {
                    Text(preset.displayTitle)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.caption2)
                            .foregroundStyle(activeTheme.accentText)
                            .accessibilityHidden(true)
                    }
                }
            }
            .padding(6)
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .background(activeTheme.cardSurface, in: outerShape)
            .overlay(
                outerShape.strokeBorder(
                    isSelected ? activeTheme.accentFill : (increased ? activeTheme.strongBorder : activeTheme.hairlineBorder),
                    lineWidth: isSelected ? 1.75 : (increased ? 1.5 : 1)
                )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 12))
        .accessibilityLabel(preset.displayTitle)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
#endif
