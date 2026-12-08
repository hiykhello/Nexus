#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Reusable concentric `10pt` continuous search input (`theme.wellSurface` + hairline border).
public struct NexusBentoSearchField: View {
    public let placeholder: String
    @Binding public var text: String
    public let accessibilityLabel: String
    public let focus: FocusState<Bool>.Binding?
    public let onSubmit: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        _ placeholder: String,
        text: Binding<String>,
        accessibilityLabel: String = "搜索",
        focus: FocusState<Bool>.Binding? = nil,
        onSubmit: (() -> Void)? = nil
    ) {
        self.placeholder = placeholder
        self._text = text
        self.accessibilityLabel = accessibilityLabel
        self.focus = focus
        self.onSubmit = onSubmit
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let increased = contrast == .increased
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.caption.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
                .accessibilityHidden(true)

            inputField
                .textFieldStyle(.plain)
                .font(.subheadline)
                #if os(iOS)
                .padding(.vertical, 10)
                #endif
                .accessibilityLabel(accessibilityLabel)

            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(theme.secondaryInk)
                        #if os(iOS)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        #else
                        .frame(width: 20, height: 20)
                        .contentShape(Circle())
                        #endif
                }
                .buttonStyle(NexusPillButtonStyle())
                .accessibilityLabel("清空搜索")
            }
        }
        #if os(iOS)
        .frame(minHeight: 44)
        .padding(.leading, 12)
        .padding(.trailing, text.isEmpty ? 12 : 2)
        #else
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        #endif
        .background(theme.wellSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    @ViewBuilder
    private var inputField: some View {
        let field = TextField(placeholder, text: $text)
        if let focus {
            if let onSubmit {
                field.focused(focus).onSubmit(onSubmit)
            } else {
                field.focused(focus)
            }
        } else if let onSubmit {
            field.onSubmit(onSubmit)
        } else {
            field
        }
    }
}

/// Tactile FlClash circular icon action button (`32pt` macOS / `44pt` iOS touch target).
public struct NexusCircleIconButton: View {
    public let systemImage: String
    public let tint: Color
    public let fill: Color
    public let tooltip: String
    public let role: ButtonRole?
    public let isDisabled: Bool
    public let action: () -> Void

    public init(
        systemImage: String,
        tint: Color,
        fill: Color,
        tooltip: String,
        role: ButtonRole? = nil,
        isDisabled: Bool = false,
        action: @escaping () -> Void
    ) {
        self.systemImage = systemImage
        self.tint = tint
        self.fill = fill
        self.tooltip = tooltip
        self.role = role
        self.isDisabled = isDisabled
        self.action = action
    }

    public var body: some View {
        Button(role: role, action: action) {
            Image(systemName: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
                #if os(iOS)
                .frame(width: 34, height: 34)
                .background(fill, in: Circle())
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                #else
                .frame(width: 32, height: 32)
                .background(fill, in: Circle())
                .contentShape(Circle())
                #endif
        }
        .buttonStyle(NexusPillButtonStyle())
        .disabled(isDisabled)
        .nexusTooltip(tooltip)
        .accessibilityLabel(tooltip)
    }
}

/// Equal-height `22pt` continuous-corner FlClash Bento KPI stat card.
public struct NexusBentoKpiCard: View {
    public let title: String
    public let value: String
    public let subtitle: String
    public let systemImage: String
    public let tint: Color
    public let compact: Bool

    @Environment(\.nexusTheme) private var theme

    public init(
        title: String,
        value: String,
        subtitle: String,
        systemImage: String,
        tint: Color,
        compact: Bool = false
    ) {
        self.title = title
        self.value = value
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.tint = tint
        self.compact = compact
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
                    .frame(width: 24, height: 24)
                    .background(tint.opacity(theme.pillFillOpacity), in: Circle())
                    .accessibilityHidden(true)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
            }

            Text(value)
                .font((compact ? Font.headline : Font.title3).weight(.bold).monospacedDigit())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)

            if !compact {
                Text(subtitle)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .bentoCard(padding: compact ? 12 : 14, cornerRadius: NexusCornerRadius.modeBar)
        .accessibilityElement(children: .combine)
    }
}

/// `12pt` continuous-corner `wellSurface` inset group with subtle hairline border used inside `16pt` cards and sheets.
public struct NexusBentoInsetGroup<Content: View>: View {
    public let padding: CGFloat
    public let content: Content
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(padding: CGFloat = 14, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased
        VStack(alignment: .leading, spacing: 10) {
            content
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.wellSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder.opacity(0.65),
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }
}

/// Compact tonal capsule badge (`Capsule()`) adhering to WCAG AA pill opacity calibration.
public struct NexusCapsuleBadge: View {
    public let title: String
    public let tint: Color
    public let fill: Color

    public init(_ title: String, tint: Color, fill: Color) {
        self.title = title
        self.tint = tint
        self.fill = fill
    }

    public var body: some View {
        Text(title)
            .font(.caption2.weight(.bold))
            .foregroundStyle(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 3.5)
            .background(fill, in: Capsule())
            .lineLimit(1)
            .truncationMode(.middle)
    }
}
#endif
