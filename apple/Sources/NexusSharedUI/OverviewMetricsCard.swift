#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash-inspired dual Download (`↓ 下载`) & Upload (`↑ 上传`) Speed Bento cards:
/// - macOS / regular iPad: two standalone `26pt` continuous Bento cards side-by-side
///   (stacked cleanly at Accessibility Dynamic Type), matching `CurrentOutboundCard` height.
/// - Compact iPhone: a `26pt` continuous Bento container hosting two `20pt` inner tonal tiles
///   side-by-side (stacked cleanly at Accessibility Dynamic Type).
/// - Each channel renders its own bottom-anchored smooth SwiftUI `Path` area sparkline
///   independently normalized to RX peak and TX peak.
public struct OverviewMetricsSection: View {
    public let metrics: MetricsSnapshot
    public let isRunning: Bool
    public let rxHistory: [Double]
    public let txHistory: [Double]
    public let rxRateBytesPerSec: Double
    public let txRateBytesPerSec: Double
    public let compact: Bool
    public let onTapConnections: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    public init(
        metrics: MetricsSnapshot,
        isRunning: Bool = true,
        rxHistory: [Double] = [],
        txHistory: [Double] = [],
        rxRateBytesPerSec: Double = 0,
        txRateBytesPerSec: Double = 0,
        compact: Bool = false,
        onTapConnections: (() -> Void)? = nil
    ) {
        self.metrics = metrics
        self.isRunning = isRunning
        self.rxHistory = rxHistory
        self.txHistory = txHistory
        self.rxRateBytesPerSec = rxRateBytesPerSec
        self.txRateBytesPerSec = txRateBytesPerSec
        self.compact = compact
        self.onTapConnections = onTapConnections
    }

    private var activeRxHistory: [Double] {
        isRunning ? rxHistory : []
    }

    private var activeTxHistory: [Double] {
        isRunning ? txHistory : []
    }

    private var rxPeak: Double {
        activeRxHistory.max() ?? 0
    }

    private var connectionsLabel: String {
        "\(metrics.activeSessions) 连接"
    }

    public var body: some View {
        let stackVertically = dynamicTypeSize.isAccessibilitySize
        if compact {
            compactBentoContainer(stackVertically: stackVertically)
        } else {
            wideDualSpeedCards(stackVertically: stackVertically)
        }
    }

    @ViewBuilder
    private func wideDualSpeedCards(stackVertically: Bool) -> some View {
        let downloadCard = SpeedBentoCard(
            arrow: "↓",
            title: "下载",
            rateBytesPerSec: isRunning ? rxRateBytesPerSec : 0,
            totalBytes: metrics.downloadBytes,
            samples: activeRxHistory,
            accent: theme.rxWave,
            inkAccent: theme.rxLine,
            trailingCaption: (isRunning && rxPeak > 0) ? NexusByteFormat.rate(rxPeak) : nil,
            connectionsLabel: nil,
            isInnerTile: false,
            onTapCard: onTapConnections,
            onTapConnections: nil
        )

        let uploadCard = SpeedBentoCard(
            arrow: "↑",
            title: "上传",
            rateBytesPerSec: isRunning ? txRateBytesPerSec : 0,
            totalBytes: metrics.uploadBytes,
            samples: activeTxHistory,
            accent: theme.txWave,
            inkAccent: theme.txLine,
            trailingCaption: nil,
            connectionsLabel: connectionsLabel,
            isInnerTile: false,
            onTapCard: onTapConnections,
            onTapConnections: onTapConnections
        )

        if stackVertically {
            VStack(spacing: 12) {
                downloadCard
                uploadCard
            }
        } else {
            HStack(spacing: 14) {
                downloadCard
                uploadCard
            }
        }
    }

    private func compactBentoContainer(stackVertically: Bool) -> some View {
        let outerShape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased

        let downloadTile = SpeedBentoCard(
            arrow: "↓",
            title: "下载",
            rateBytesPerSec: isRunning ? rxRateBytesPerSec : 0,
            totalBytes: metrics.downloadBytes,
            samples: activeRxHistory,
            accent: theme.rxWave,
            inkAccent: theme.rxLine,
            trailingCaption: nil,
            connectionsLabel: nil,
            isInnerTile: true,
            onTapCard: onTapConnections,
            onTapConnections: nil
        )

        let uploadTile = SpeedBentoCard(
            arrow: "↑",
            title: "上传",
            rateBytesPerSec: isRunning ? txRateBytesPerSec : 0,
            totalBytes: metrics.uploadBytes,
            samples: activeTxHistory,
            accent: theme.txWave,
            inkAccent: theme.txLine,
            trailingCaption: nil,
            connectionsLabel: nil,
            isInnerTile: true,
            onTapCard: onTapConnections,
            onTapConnections: nil
        )

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Text("实时速率")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                ConnectionsCapsuleButton(
                    label: connectionsLabel,
                    onTap: onTapConnections
                )
            }

            if stackVertically {
                VStack(spacing: 10) {
                    downloadTile
                    uploadTile
                }
            } else {
                HStack(spacing: 10) {
                    downloadTile
                    uploadTile
                }
            }
        }
        .padding(16)
        .background(theme.cardSurface, in: outerShape)
        .overlay(
            outerShape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }
}

private struct SpeedBentoCard: View {
    let arrow: String
    let title: String
    let rateBytesPerSec: Double
    let totalBytes: UInt64
    let samples: [Double]
    let accent: Color
    let inkAccent: Color
    let trailingCaption: String?
    let connectionsLabel: String?
    let isInnerTile: Bool
    let onTapCard: (() -> Void)?
    let onTapConnections: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        let radius: CGFloat = isInnerTile ? 20 : NexusCornerRadius.bento
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        let increased = contrast == .increased
        let rateParts = NexusByteFormat.splitRate(rateBytesPerSec)
        let totalText = NexusByteFormat.bytes(totalBytes)
        let cardSurface: Color = isInnerTile ? theme.wellSurface : theme.cardSurface
        let waveHeight: CGFloat = isInnerTile ? 52 : 76
        let minCardHeight: CGFloat? = dynamicTypeSize.isAccessibilitySize ? nil : (isInnerTile ? 120 : 188)

        let cardBody = ZStack(alignment: .bottom) {
            SingleChannelAreaSparkline(
                samples: samples,
                accent: accent,
                height: waveHeight
            )
            .allowsHitTesting(false)

            VStack(alignment: .leading, spacing: isInnerTile ? 4 : 7) {
                HStack(alignment: .center, spacing: 5) {
                    Text(arrow)
                        .font(.caption.weight(.heavy))
                        .foregroundStyle(inkAccent)
                        .accessibilityHidden(true)
                    Text(title)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if let connectionsLabel {
                        ConnectionsCapsuleButton(
                            label: connectionsLabel,
                            onTap: onTapConnections
                        )
                    } else if let trailingCaption, !trailingCaption.isEmpty {
                        Text(trailingCaption)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(theme.secondaryInk)
                            .lineLimit(1)
                    }
                }

                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text(rateParts.value)
                        .font((isInnerTile ? Font.title3 : Font.title2).weight(.bold).monospacedDigit())
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                    Text(rateParts.unit)
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }

                Text(totalText)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)

                Spacer(minLength: isInnerTile ? 18 : 34)
            }
            .padding(isInnerTile ? 13 : 18)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, minHeight: minCardHeight, alignment: .topLeading)
        .background(cardSurface, in: shape)
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                isInnerTile
                    ? (increased ? theme.strongBorder : Color.clear)
                    : (increased ? theme.strongBorder : theme.hairlineBorder),
                lineWidth: increased ? 1.5 : 0.75
            )
        )
        .contentShape(shape)

        if connectionsLabel == nil, let onTapCard {
            Button(action: onTapCard) {
                cardBody
            }
            .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: radius))
            .accessibilityLabel("\(title) \(rateParts.value) \(rateParts.unit)，累计 \(totalText)")
            .accessibilityHint("轻点查看流量与连接")
        } else {
            cardBody
                .accessibilityElement(children: .contain)
        }
    }
}

private struct ConnectionsCapsuleButton: View {
    let label: String
    let onTap: (() -> Void)?

    @Environment(\.nexusTheme) private var theme
    #if os(macOS)
    @State private var isHovered = false
    #endif

    private var hovered: Bool {
        #if os(macOS)
        return isHovered
        #else
        return false
        #endif
    }

    var body: some View {
        let pill = HStack(spacing: 3) {
            Text(label)
                .font(.caption2.weight(.bold).monospacedDigit())
                .foregroundStyle(hovered ? theme.accentText : theme.secondaryInk)
                .lineLimit(1)
            if onTap != nil {
                Image(systemName: "chevron.right")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(hovered ? theme.accentText : theme.secondaryInk)
                    .accessibilityHidden(true)
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(
            hovered ? theme.accentFill.opacity(theme.pillFillOpacity) : theme.wellSurface,
            in: Capsule()
        )

        if let onTap {
            Button(action: onTap) {
                pill
                    #if os(iOS)
                    .frame(minHeight: 44)
                    .contentShape(Rectangle())
                    #endif
            }
            .buttonStyle(.plain)
            #if os(macOS)
            .onHover { isHovered = $0 }
            #endif
            .accessibilityLabel("查看 \(label)")
        } else {
            pill
        }
    }
}

/// Bottom-anchored smooth monotonic cubic-Hermite SwiftUI `Path` area sparkline,
/// independently normalized to the single channel's own peak sample.
private struct SingleChannelAreaSparkline: View {
    let samples: [Double]
    let accent: Color
    let height: CGFloat
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Canvas { context, size in
            guard size.width > 4, size.height > 4 else { return }
            let peak = samples.max() ?? 0
            guard samples.count >= 2, peak > 0 else {
                let y = size.height - 6
                var flat = Path()
                flat.move(to: CGPoint(x: 0, y: y))
                flat.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(
                    flat,
                    with: .color(accent.opacity(0.24)),
                    style: StrokeStyle(lineWidth: 1.5, lineCap: .round)
                )
                return
            }

            let scalePeak = max(1024.0, peak)
            let topPad: CGFloat = 6
            let bottomY = size.height
            let usableHeight = max(2, bottomY - topPad - 2)
            let stepX = size.width / CGFloat(samples.count - 1)

            var points: [CGPoint] = []
            points.reserveCapacity(samples.count)
            for (idx, sample) in samples.enumerated() {
                let ratio = min(1.0, max(0.0, sample / scalePeak))
                let x = CGFloat(idx) * stepX
                let y = bottomY - 2 - CGFloat(ratio) * usableHeight
                points.append(CGPoint(x: x, y: y))
            }

            var linePath = Path()
            linePath.move(to: points[0])
            for idx in 1..<points.count {
                let prev = points[idx - 1]
                let curr = points[idx]
                let midX = (prev.x + curr.x) * 0.5
                linePath.addCurve(
                    to: curr,
                    control1: CGPoint(x: midX, y: prev.y),
                    control2: CGPoint(x: midX, y: curr.y)
                )
            }

            var areaPath = linePath
            areaPath.addLine(to: CGPoint(x: size.width, y: size.height))
            areaPath.addLine(to: CGPoint(x: 0, y: size.height))
            areaPath.closeSubpath()

            let topAlpha = theme.isDark ? 0.24 : 0.16
            let gradient = Gradient(colors: [
                accent.opacity(topAlpha),
                accent.opacity(0.02),
            ])
            context.fill(
                areaPath,
                with: .linearGradient(
                    gradient,
                    startPoint: CGPoint(x: 0, y: topPad),
                    endPoint: CGPoint(x: 0, y: size.height)
                )
            )
            context.stroke(
                linePath,
                with: .color(accent),
                style: StrokeStyle(lineWidth: 2.0, lineCap: .round, lineJoin: .round)
            )
        }
        .frame(height: height)
        .accessibilityHidden(true)
    }
}
#endif
