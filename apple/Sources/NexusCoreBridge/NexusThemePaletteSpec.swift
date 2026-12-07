import Foundation

/// Pure sRGB color triple used as the single source of truth for Apple matte instrument themes
/// and WCAG 2.1 AA contrast verification in SwiftPM unit tests.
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
/// Unified FlClash Material You / Continuous-Corner Bento neutral surface hierarchy:
/// - Light (`paper`): `#F2F3F7` page -> `#FFFFFF` card -> `#F1F3F8` well -> `#E7EAF2` inset -> `#E8EAF2` hairline
/// - Dark (`obsidian`): `#111318` page -> `#1A1D24` card -> `#22262F` well -> `#2A2F3A` inset -> `#242833` hairline
/// - Amber (`studioAmber`): `#141210` page -> `#1D1A17` card -> `#26221D` well -> `#302B24` inset -> `#292520` hairline
public struct NexusThemePaletteSpec: Sendable, Equatable {
    public let isDark: Bool
    public let chassisBackground: NexusThemeRGB
    public let canvasBackground: NexusThemeRGB
    public let cardSurface: NexusThemeRGB
    public let wellSurface: NexusThemeRGB
    public let insetSurface: NexusThemeRGB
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
    public let dangerFill: NexusThemeRGB
    public let rxLine: NexusThemeRGB
    public let txLine: NexusThemeRGB
    public let rxWave: NexusThemeRGB
    public let txWave: NexusThemeRGB

    /// Pill background opacity calibrated so every semantic foreground maintains WCAG AA `>= 4.5:1`
    /// over both `cardSurface` and `wellSurface`.
    public var pillFillOpacity: Double { isDark ? 0.12 : 0.10 }

    public static func obsidian(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x6F7A8E)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x111318),
            canvasBackground: NexusThemeRGB(0x111318),
            cardSurface: NexusThemeRGB(0x1A1D24),
            wellSurface: NexusThemeRGB(0x22262F),
            insetSurface: NexusThemeRGB(0x2A2F3A),
            hoverSurface: NexusThemeRGB(0x2A2F3A),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x242833),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0x9BA4B6),
            accentFill: NexusThemeRGB(0x5B87FF),
            accentFillInk: NexusThemeRGB(0x0B1224),
            accentText: NexusThemeRGB(0x7AA2FF),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFBBF24),
            danger: NexusThemeRGB(0xF87171),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0x7AA2FF),
            txLine: NexusThemeRGB(0xA5B4FC),
            rxWave: NexusThemeRGB(0x7AA2FF),
            txWave: NexusThemeRGB(0xA5B4FC)
        )
    }

    public static func paper(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x64748B)
        return NexusThemePaletteSpec(
            isDark: false,
            chassisBackground: NexusThemeRGB(0xF2F3F7),
            canvasBackground: NexusThemeRGB(0xF2F3F7),
            cardSurface: NexusThemeRGB(0xFFFFFF),
            wellSurface: NexusThemeRGB(0xF1F3F8),
            insetSurface: NexusThemeRGB(0xE7EAF2),
            hoverSurface: NexusThemeRGB(0xE7EAF2),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0xE8EAF2),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0x505868),
            accentFill: NexusThemeRGB(0x3669F2),
            accentFillInk: NexusThemeRGB(0xFFFFFF),
            accentText: NexusThemeRGB(0x1D4ED8),
            signalEmerald: NexusThemeRGB(0x0D7238),
            signalEmeraldFill: NexusThemeRGB(0x15803D),
            warning: NexusThemeRGB(0x9A4608),
            slowLatency: NexusThemeRGB(0x9A4608),
            danger: NexusThemeRGB(0xB91C1C),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0x1D4ED8),
            txLine: NexusThemeRGB(0x4F46E5),
            rxWave: NexusThemeRGB(0x3B6EF6),
            txWave: NexusThemeRGB(0x6366F1)
        )
    }

    public static func studioAmber(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x7E7160)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x141210),
            canvasBackground: NexusThemeRGB(0x141210),
            cardSurface: NexusThemeRGB(0x1D1A17),
            wellSurface: NexusThemeRGB(0x26221D),
            insetSurface: NexusThemeRGB(0x302B24),
            hoverSurface: NexusThemeRGB(0x302B24),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x292520),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0xC0B6A8),
            accentFill: NexusThemeRGB(0xF59E0B),
            accentFillInk: NexusThemeRGB(0x14120F),
            accentText: NexusThemeRGB(0xFBBF24),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFBBF24),
            danger: NexusThemeRGB(0xF87171),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0xF59E0B),
            txLine: NexusThemeRGB(0xFCD34D),
            rxWave: NexusThemeRGB(0xF59E0B),
            txWave: NexusThemeRGB(0xFCD34D)
        )
    }
}
