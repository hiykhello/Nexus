#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Restrained FlClash latency spectrum capsule bar (`3pt` standard / `2pt` mini) rendered with
/// `Canvas` at `0ms` update latency (healthy green, slow amber, timeout red, unprobed muted).
public struct LatencySpectrumBar: View {
    public let summary: GroupLatencySummary
    public let barHeight: CGFloat
    @Environment(\.nexusTheme) private var theme

    public init(summary: GroupLatencySummary, barHeight: CGFloat = 3) {
        self.summary = summary
        self.barHeight = barHeight
    }

    public var body: some View {
        Canvas { context, size in
            let total = max(1, summary.totalCount)
            let calmHealthyCount = summary.fastCount + summary.goodCount + summary.midCount
            let segments: [(Int, Color)] = [
                (calmHealthyCount, theme.signalEmeraldFill),
                (summary.slowCount, theme.warning),
                (summary.timeoutCount, theme.danger),
                (summary.unprobedCount, theme.hairlineBorder),
            ]
            var cursorX: CGFloat = 0
            for (count, color) in segments where count > 0 {
                let w = size.width * CGFloat(count) / CGFloat(total)
                let rect = CGRect(x: cursorX, y: 0, width: max(1.0, w), height: size.height)
                context.fill(Path(rect), with: .color(color))
                cursorX += w
            }
            if cursorX == 0 {
                let rect = CGRect(x: 0, y: 0, width: size.width, height: size.height)
                context.fill(Path(rect), with: .color(theme.hairlineBorder))
            }
        }
        .frame(height: barHeight)
        .clipShape(Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilitySummaryText)
    }

    private var accessibilitySummaryText: String {
        if let p50 = summary.p50Ms {
            return "延迟分布：可用 \(summary.healthyCount) / \(summary.totalCount)，中位数 \(p50) 毫秒"
        }
        return "延迟分布：可用 \(summary.healthyCount) / \(summary.totalCount)，暂无测速数据"
    }
}

/// `2pt` dual-tone relative traffic share micro-bar (download Indigo/RX + upload Signal Emerald)
/// scaled against the heaviest active connection.
public struct TrafficShareMicroBar: View {
    public let uploadBytes: UInt64
    public let downloadBytes: UInt64
    public let maxTotalBytes: UInt64
    @Environment(\.nexusTheme) private var theme

    public init(uploadBytes: UInt64, downloadBytes: UInt64, maxTotalBytes: UInt64) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.maxTotalBytes = max(1, maxTotalBytes)
    }

    public var body: some View {
        Canvas { context, size in
            let bgRect = CGRect(x: 0, y: 0, width: size.width, height: size.height)
            context.fill(Path(bgRect), with: .color(theme.wellSurface))

            let total = uploadBytes &+ downloadBytes
            guard total > 0 else { return }
            let scale = min(1.0, Double(total) / Double(maxTotalBytes))
            let filledWidth = max(2.0, size.width * CGFloat(scale))
            let downRatio = Double(downloadBytes) / Double(total)
            let downWidth = filledWidth * CGFloat(downRatio)
            let upWidth = filledWidth - downWidth

            if downWidth > 0.5 {
                context.fill(
                    Path(CGRect(x: 0, y: 0, width: downWidth, height: size.height)),
                    with: .color(theme.rxLine)
                )
            }
            if upWidth > 0.5 {
                context.fill(
                    Path(CGRect(x: downWidth, y: 0, width: upWidth, height: size.height)),
                    with: .color(theme.txLine)
                )
            }
        }
        .frame(height: 2)
        .clipShape(Capsule())
        .accessibilityHidden(true)
    }
}
#endif
