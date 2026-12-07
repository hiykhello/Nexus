import Foundation

/// Pure sRGB color triple used as the single source of truth for Apple matte instrument themes
/// and WCAG 2.1 AA contrast verification in SwiftPM unit tests (`gui-flagship-spec.md` §1.2).
public struct NexusThemeRGB: Sendable, Equatable, Hashable {
    public let red: UInt8
    public let green: UInt8
    public let blue: UInt8

    public init(_ hex: UInt32) {
        self.red = UInt8((hex >> 16) & 0xFF)
        self.green = UInt8((hex >> 8) & 0xFF)
        self.blue = UInt8(hex & 0xFF)
    }

    public init(red: UInt8, green: UInt8, blue: UInt8) {
        self.red = red
        self.green = green
        self.blue = blue
    }

    public var redComponent: Double { Double(red) / 255.0 }
    public var greenComponent: Double { Double(green) / 255.0 }
    public var blueComponent: Double { Double(blue) / 255.0 }

    /// WCAG 2.1 relative luminance (`0.0...1.0`).
    public var relativeLuminance: Double {
        func linearize(_ channel: Double) -> Double {
            channel <= 0.04045 ? (channel / 12.92) : pow((channel + 0.055) / 1.055, 2.4)
        }
        let r = linearize(redComponent)
        let g = linearize(greenComponent)
        let b = linearize(blueComponent)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    /// WCAG 2.1 contrast ratio (`1.0...21.0`) against `other`.
    public func contrastRatio(against other: NexusThemeRGB) -> Double {
        let l1 = relativeLuminance
        let l2 = other.relativeLuminance
        let lighter = max(l1, l2)
        let darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }

    /// Porter-Duff source-over alpha composite of `self` over an opaque `background`.
    public func blended(over background: NexusThemeRGB, alpha: Double) -> NexusThemeRGB {
        let a = min(1.0, max(0.0, alpha))
        let inv = 1.0 - a
        let r = UInt8(min(255, max(0, Int((redComponent * a + background.redComponent * inv) * 255.0 + 0.5))))
        let g = UInt8(min(255, max(0, Int((greenComponent * a + background.greenComponent * inv) * 255.0 + 0.5))))
        let b = UInt8(min(255, max(0, Int((blueComponent * a + background.blueComponent * inv) * 255.0 + 0.5))))
        return NexusThemeRGB(red: r, green: g, blue: b)
    }
}

/// Platform-independent sRGB token definitions backing `NexusThemeTokens` in `NexusSharedUI`.
public struct NexusThemePaletteSpec: Sendable, Equatable {
    public let isDark: Bool
    public let chassisBackground: NexusThemeRGB
    public let canvasBackground: NexusThemeRGB
    public let cardSurface: NexusThemeRGB
    public let wellSurface: NexusThemeRGB
    public let hoverSurface: NexusThemeRGB
    public let hairlineBorder: NexusThemeRGB
    public let strongBorder: NexusThemeRGB
    public let secondaryInk: NexusThemeRGB
    public let accentFill: NexusThemeRGB
    public let accentFillInk: NexusThemeRGB
    public let accentText: NexusThemeRGB
    public let signalEmerald: NexusThemeRGB
    public let signalEmeraldFill: NexusThemeRGB
    public let warning: NexusThemeRGB
    public let slowLatency: NexusThemeRGB
    public let danger: NexusThemeRGB
    public let rxLine: NexusThemeRGB
    public let txLine: NexusThemeRGB

    /// Pill background opacity calibrated so every semantic foreground maintains WCAG AA `>= 4.5:1`
    /// over both `cardSurface` and `wellSurface`.
    public var pillFillOpacity: Double { isDark ? 0.12 : 0.10 }

    public static func obsidian(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x64748B)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x131923),
            canvasBackground: NexusThemeRGB(0x0F141C),
            cardSurface: NexusThemeRGB(0x171E29),
            wellSurface: NexusThemeRGB(0x1E2736),
            hoverSurface: NexusThemeRGB(0x212C3D),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x263142),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0xA3B3C9),
            accentFill: NexusThemeRGB(0x2563EB),
            accentFillInk: NexusThemeRGB(0xFFFFFF),
            accentText: NexusThemeRGB(0x60A5FA),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFB923C),
            danger: NexusThemeRGB(0xF87171),
            rxLine: NexusThemeRGB(0x60A5FA),
            txLine: NexusThemeRGB(0xC084FC)
        )
    }

    public static func paper(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x64748B)
        return NexusThemePaletteSpec(
            isDark: false,
            chassisBackground: NexusThemeRGB(0xFFFFFF),
            canvasBackground: NexusThemeRGB(0xF6F5F2),
            cardSurface: NexusThemeRGB(0xFFFFFF),
            wellSurface: NexusThemeRGB(0xF8FAFC),
            hoverSurface: NexusThemeRGB(0xF1F5F9),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0xE2E8F0),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0x475569),
            accentFill: NexusThemeRGB(0x2563EB),
            accentFillInk: NexusThemeRGB(0xFFFFFF),
            accentText: NexusThemeRGB(0x1D4ED8),
            signalEmerald: NexusThemeRGB(0x047857),
            signalEmeraldFill: NexusThemeRGB(0x059669),
            warning: NexusThemeRGB(0x92400E),
            slowLatency: NexusThemeRGB(0xC2410C),
            danger: NexusThemeRGB(0xB91C1C),
            rxLine: NexusThemeRGB(0x0369A1),
            txLine: NexusThemeRGB(0x6D28D9)
        )
    }

    public static func studioAmber(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x786B59)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x161411),
            canvasBackground: NexusThemeRGB(0x12100E),
            cardSurface: NexusThemeRGB(0x1B1815),
            wellSurface: NexusThemeRGB(0x24201B),
            hoverSurface: NexusThemeRGB(0x29241E),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x2F2A23),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0xC2B8AA),
            accentFill: NexusThemeRGB(0xF59E0B),
            accentFillInk: NexusThemeRGB(0x14120F),
            accentText: NexusThemeRGB(0xFBBF24),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFB923C),
            danger: NexusThemeRGB(0xF87171),
            rxLine: NexusThemeRGB(0xF59E0B),
            txLine: NexusThemeRGB(0xC084FC)
        )
    }
}
