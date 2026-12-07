#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge
#if os(macOS)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// Unified FlClash continuous-corner radius scale shared across macOS & iOS Bento views.
public enum NexusCornerRadius {
    public static let bento: CGFloat = 26
    public static let modeBar: CGFloat = 22
    public static let tile: CGFloat = 18
    public static let proxyCard: CGFloat = 16
    public static let control: CGFloat = 12
}

/// Pure byte and transfer-rate formatters (zero formatter object allocations in SwiftUI `body`).
public enum NexusByteFormat {
    public static func bytes(_ count: UInt64) -> String {
        let kb = 1024.0
        let mb = kb * 1024.0
        let gb = mb * 1024.0
        let value = Double(count)
        if value >= gb { return String(format: "%.2f GiB", value / gb) }
        if value >= mb { return String(format: "%.1f MiB", value / mb) }
        if value >= kb { return String(format: "%.1f KiB", value / kb) }
        return "\(count) B"
    }

    public static func rate(_ bytesPerSecond: Double) -> String {
        let parts = splitRate(bytesPerSecond)
        return "\(parts.value) \(parts.unit)"
    }

    public static func splitRate(_ bytesPerSecond: Double) -> (value: String, unit: String) {
        let clamped = max(0, bytesPerSecond)
        let kb = 1024.0
        let mb = kb * 1024.0
        if clamped >= mb { return (String(format: "%.2f", clamped / mb), "MiB/s") }
        if clamped >= kb { return (String(format: "%.1f", clamped / kb), "KiB/s") }
        return (String(format: "%.0f", clamped), "B/s")
    }

    @MainActor
    public static func copyToClipboard(_ text: String) {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        #elseif canImport(UIKit)
        UIPasteboard.general.string = text
        #endif
    }

    @MainActor
    public static func readClipboardString() -> String? {
        #if os(macOS)
        return NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines)
        #elseif canImport(UIKit)
        return UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines)
        #else
        return nil
        #endif
    }
}

/// Non-color SF Symbol mapping for RTT tiers (paired with `NexusThemeTokens.rttColor`
/// under Nexus native 4-tier latency thresholds: `< 180 ms` ok, `< 350 ms` warn, `>= 350 ms` slow, timeout/error danger).
public enum NexusPalette {
    public static func rttSymbol(latencyMs: Int64?, state: String) -> String {
        let lower = state.lowercased()
        if lower == "down" || lower == "failed" || lower == "error" || lower == "timeout" || lower == "unreachable" {
            return "xmark.circle.fill"
        }
        guard let ms = latencyMs, ms >= 0 else { return "minus.circle" }
        if ms < 180 { return "checkmark.circle.fill" }
        if ms < 350 { return "exclamationmark.triangle.fill" }
        return "xmark.octagon.fill"
    }
}

/// Continuous-corner Bento card modifier with neutral tonal theme tokens, Increased Contrast support,
/// and zero `.compositingGroup()` overhead.
public struct BentoCardModifier: ViewModifier {
    private let padding: CGFloat
    private let cornerRadius: CGFloat
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(padding: CGFloat = 12, cornerRadius: CGFloat = NexusCornerRadius.tile) {
        self.padding = padding
        self.cornerRadius = cornerRadius
    }

    public func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let increased = contrast == .increased
        content
            .padding(padding)
            .background(theme.cardSurface, in: shape)
            .overlay(
                shape.strokeBorder(
                    increased ? theme.strongBorder : theme.hairlineBorder,
                    lineWidth: increased ? 1.5 : 0.75
                )
            )
    }
}

public extension View {
    func bentoCard(padding: CGFloat = 12, cornerRadius: CGFloat = NexusCornerRadius.tile) -> some View {
        modifier(BentoCardModifier(padding: padding, cornerRadius: cornerRadius))
    }

    @ViewBuilder
    func nexusTooltip(_ text: String) -> some View {
        #if os(macOS)
        self.help(text)
        #else
        self
        #endif
    }
}

/// Tactile, Reduce-Motion-aware button style for filter & group pills with pointer-down press feedback,
/// subtle macOS hover tint, and >= 44pt iOS touch targets.
public struct NexusPillButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        NexusPillButtonBody(configuration: configuration)
    }
}

private struct NexusPillButtonBody: View {
    let configuration: ButtonStyleConfiguration
    @Environment(\.nexusTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @State private var isHovered = false
    #endif

    var body: some View {
        configuration.label
            #if os(macOS)
            .background(isHovered ? theme.hoverSurface : Color.clear, in: Capsule())
            .onHover { isHovered = $0 }
            #elseif os(iOS)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            #endif
            .scaleEffect((!reduceMotion && configuration.isPressed) ? 0.97 : 1.0)
            .opacity(configuration.isPressed ? 0.85 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.11), value: configuration.isPressed)
    }
}

/// Defers `ProgressView` display by ~250ms so sub-250ms local probes and DNS queries never flash a spinner.
public struct DeferredSpinnerView: View {
    public let isActive: Bool
    public let delayMilliseconds: Int
    @State private var visible = false

    public init(isActive: Bool, delayMilliseconds: Int = 250) {
        self.isActive = isActive
        self.delayMilliseconds = delayMilliseconds
    }

    public var body: some View {
        Group {
            if visible {
                ProgressView()
                    .controlSize(.small)
            }
        }
        .task(id: isActive) {
            guard isActive else {
                visible = false
                return
            }
            try? await Task.sleep(for: .milliseconds(delayMilliseconds))
            guard !Task.isCancelled else { return }
            visible = true
        }
    }
}

/// Fixed-minWidth, right-aligned live numeric label preventing 1Hz horizontal layout jitter.
public struct LiveRateLabel: View {
    public let text: String
    public let systemImage: String
    public let tint: Color
    @ScaledMetric(relativeTo: .caption) private var minSlotWidth: CGFloat = 82

    public init(text: String, systemImage: String, tint: Color) {
        self.text = text
        self.systemImage = systemImage
        self.tint = tint
    }

    public var body: some View {
        HStack(spacing: 4) {
            Image(systemName: systemImage)
                .accessibilityHidden(true)
            Text(text)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.85)
                .frame(minWidth: minSlotWidth, alignment: .trailing)
        }
        .font(.caption.weight(.medium))
        .foregroundStyle(tint)
        .accessibilityElement(children: .combine)
    }
}

/// Latency badge combining semantic color, non-color SF Symbol, and monospaced digits for WCAG AA accessibility.
public struct RttPillView: View {
    public let latencyMs: Int64?
    public let state: String
    @Environment(\.nexusTheme) private var theme

    public init(latencyMs: Int64?, state: String = "up") {
        self.latencyMs = latencyMs
        self.state = state
    }

    private var labelText: String {
        if let ms = latencyMs, ms >= 0 { return "\(ms) ms" }
        switch state.lowercased() {
        case "down", "failed", "error", "timeout": return "超时"
        case "idle", "unknown", "up", "": return "—"
        default: return state
        }
    }

    public var body: some View {
        let tint = theme.rttColor(latencyMs: latencyMs, state: state)
        let symbol = NexusPalette.rttSymbol(latencyMs: latencyMs, state: state)
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.caption2)
                .accessibilityHidden(true)
            Text(labelText)
                .font(.caption.weight(.semibold).monospacedDigit())
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(tint.opacity(theme.pillFillOpacity), in: Capsule())
        .accessibilityElement(children: .combine)
        .accessibilityLabel("延迟 \(labelText)")
    }
}

/// Shared dismissible error banner with optional retry CTA, supporting both standalone
/// shell placement and flush hairline-separated placement inside a parent card.
public struct ActionErrorBanner: View {
    public let message: String
    public let flush: Bool
    public let onRetry: (() -> Void)?
    public let onDismiss: (() -> Void)?
    @Environment(\.nexusTheme) private var theme

    public init(
        message: String,
        flush: Bool = false,
        onRetry: (() -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.message = message
        self.flush = flush
        self.onRetry = onRetry
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let row = HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(theme.warning)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer(minLength: 4)
            if let onRetry {
                Button("重试", action: onRetry)
                    .buttonStyle(.bordered)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #else
                    .controlSize(.small)
                    #endif
            }
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption2.weight(.semibold))
                        #if os(iOS)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("关闭错误提示")
            }
        }
        if flush {
            VStack(alignment: .leading, spacing: 8) {
                Divider()
                row
            }
        } else {
            row
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(theme.warning.opacity(theme.pillFillOpacity), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
    }
}

/// Live connection/core status capsule using dedicated Signal Emerald when online.
public struct StatusBadgeView: View {
    public let isOnline: Bool
    public let label: String
    @Environment(\.nexusTheme) private var theme

    public init(isOnline: Bool, label: String) {
        self.isOnline = isOnline
        self.label = label
    }

    public var body: some View {
        let tint = isOnline ? theme.signalEmerald : Color.secondary
        HStack(spacing: 6) {
            Circle()
                .fill(tint)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            Text(label)
                .font(.caption.weight(.semibold))
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(tint.opacity(theme.pillFillOpacity), in: Capsule())
        .accessibilityElement(children: .combine)
    }
}
#endif
