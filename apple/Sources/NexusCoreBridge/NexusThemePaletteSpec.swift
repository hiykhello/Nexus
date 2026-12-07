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
/// Sage-Neutral border-first layered surface hierarchy:
/// - Light (`paper`): `#F5F6F5` page -> `#FFFFFF` card -> `#F0F2F1` well -> `#E6E9E8` inset -> `#E4E7E6` hairline
/// - Dark (`obsidian`): `#111413` page -> `#181C1B` card -> `#202524` well -> `#272D2B` inset -> `#2A302E` hairline
/// - Amber (`studioAmber`): `#141210` page -> `#1C1916` card -> `#25201B` well -> `#302A23` inset -> `#2F2922` hairline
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
        let strong = NexusThemeRGB(0x73807C)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x141817),
            canvasBackground: NexusThemeRGB(0x111413),
            cardSurface: NexusThemeRGB(0x181C1B),
            wellSurface: NexusThemeRGB(0x202524),
            insetSurface: NexusThemeRGB(0x272D2B),
            hoverSurface: NexusThemeRGB(0x272D2B),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x2A302E),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0xA2AEA9),
            accentFill: NexusThemeRGB(0x3F6A62),
            accentFillInk: NexusThemeRGB(0xFFFFFF),
            accentText: NexusThemeRGB(0x82B5AB),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFB923C),
            danger: NexusThemeRGB(0xF87171),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0x60A5FA),
            txLine: NexusThemeRGB(0x34D399),
            rxWave: NexusThemeRGB(0x60A5FA),
            txWave: NexusThemeRGB(0x34D399)
        )
    }

    public static func paper(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x606E6A)
        return NexusThemePaletteSpec(
            isDark: false,
            chassisBackground: NexusThemeRGB(0xFAFBFA),
            canvasBackground: NexusThemeRGB(0xF5F6F5),
            cardSurface: NexusThemeRGB(0xFFFFFF),
            wellSurface: NexusThemeRGB(0xF0F2F1),
            insetSurface: NexusThemeRGB(0xE6E9E8),
            hoverSurface: NexusThemeRGB(0xE6E9E8),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0xE4E7E6),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0x4E5855),
            accentFill: NexusThemeRGB(0x4F6F69),
            accentFillInk: NexusThemeRGB(0xFFFFFF),
            accentText: NexusThemeRGB(0x35544E),
            signalEmerald: NexusThemeRGB(0x0D7238),
            signalEmeraldFill: NexusThemeRGB(0x15803D),
            warning: NexusThemeRGB(0x9A4608),
            slowLatency: NexusThemeRGB(0xB03707),
            danger: NexusThemeRGB(0xB91C1C),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0x1D4ED8),
            txLine: NexusThemeRGB(0x0D7238),
            rxWave: NexusThemeRGB(0x2563EB),
            txWave: NexusThemeRGB(0x16A34A)
        )
    }

    public static func studioAmber(increasedContrast: Bool) -> NexusThemePaletteSpec {
        let strong = NexusThemeRGB(0x807260)
        return NexusThemePaletteSpec(
            isDark: true,
            chassisBackground: NexusThemeRGB(0x171411),
            canvasBackground: NexusThemeRGB(0x141210),
            cardSurface: NexusThemeRGB(0x1C1916),
            wellSurface: NexusThemeRGB(0x25201B),
            insetSurface: NexusThemeRGB(0x302A23),
            hoverSurface: NexusThemeRGB(0x302A23),
            hairlineBorder: increasedContrast ? strong : NexusThemeRGB(0x2F2922),
            strongBorder: strong,
            secondaryInk: NexusThemeRGB(0xC0B6A8),
            accentFill: NexusThemeRGB(0xF59E0B),
            accentFillInk: NexusThemeRGB(0x14120F),
            accentText: NexusThemeRGB(0xFBBF24),
            signalEmerald: NexusThemeRGB(0x34D399),
            signalEmeraldFill: NexusThemeRGB(0x10B981),
            warning: NexusThemeRGB(0xFBBF24),
            slowLatency: NexusThemeRGB(0xFB923C),
            danger: NexusThemeRGB(0xF87171),
            dangerFill: NexusThemeRGB(0xDC2626),
            rxLine: NexusThemeRGB(0x60A5FA),
            txLine: NexusThemeRGB(0x34D399),
            rxWave: NexusThemeRGB(0x60A5FA),
            txWave: NexusThemeRGB(0x34D399)
        )
    }
}
