#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Calm, subtle-surface Overview throughput section shared between macOS and iOS:
/// full-width sparkline with single 50% horizontal guide, quiet `↓` / `↑` rates + cumulative totals,
/// and a clean clickable connection count link.
public struct OverviewMetricsSection: View {
    public let metrics: MetricsSnapshot
    public let isRunning: Bool
    public let rxHistory: [Double]
    public let txHistory: [Double]
    public let rxRateBytesPerSec: Double
    public let txRateBytesPerSec: Double
    public let onTapConnections: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme
    @ScaledMetric(relativeTo: .subheadline) private var rateSlotWidth: CGFloat = 86
    #if os(macOS)
    @State private var isConnectionsHovered = false
    #endif

    public init(
        metrics: MetricsSnapshot,
        isRunning: Bool = true,
        rxHistory: [Double] = [],
        txHistory: [Double] = [],
        rxRateBytesPerSec: Double = 0,
        txRateBytesPerSec: Double = 0,
        onTapConnections: (() -> Void)? = nil
    ) {
        self.metrics = metrics
        self.isRunning = isRunning
        self.rxHistory = rxHistory
        self.txHistory = txHistory
        self.rxRateBytesPerSec = rxRateBytesPerSec
        self.txRateBytesPerSec = txRateBytesPerSec
        self.onTapConnections = onTapConnections
    }

    private var connectionsHovered: Bool {
        #if os(macOS)
        return isConnectionsHovered
        #else
        return false
        #endif
    }

    public var body: some View {
        let sparklineShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let increased = contrast == .increased
        VStack(alignment: .leading, spacing: 12) {
            ThroughputSparklineView(
                rxSamples: rxHistory,
                txSamples: txHistory,
                onsetMarkers: [],
                height: 88,
                showOnsetBadge: false
            )
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(theme.cardSurface, in: sparklineShape)
            .overlay(
                sparklineShape.strokeBorder(
                    increased ? theme.strongBorder : theme.hairlineBorder.opacity(0.6),
                    lineWidth: increased ? 1.5 : 0.75
                )
            )

            metricsFooter
        }
    }

    private var metricsFooter: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 20) {
                throughputColumns
                Spacer(minLength: 8)
                connectionsLink
            }
            VStack(alignment: .leading, spacing: 8) {
                throughputColumns
                connectionsLink
            }
        }
    }

    private var throughputColumns: some View {
        HStack(spacing: 18) {
            rateMetricSlot(
                symbol: "↓",
                rate: NexusByteFormat.rate(rxRateBytesPerSec),
                total: NexusByteFormat.bytes(metrics.downloadBytes),
                tint: theme.rxLine,
                accessibilityPrefix: "下行"
            )
            rateMetricSlot(
                symbol: "↑",
                rate: NexusByteFormat.rate(txRateBytesPerSec),
                total: NexusByteFormat.bytes(metrics.uploadBytes),
                tint: theme.txLine,
                accessibilityPrefix: "上行"
            )
        }
    }

    private func rateMetricSlot(
        symbol: String,
        rate: String,
        total: String,
        tint: Color,
        accessibilityPrefix: String
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(symbol)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            Text(rate)
                .font(.subheadline.weight(.medium).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
                .frame(minWidth: rateSlotWidth, alignment: .leading)
            Text(total)
                .font(.caption.monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(accessibilityPrefix) \(rate)，累计 \(total)")
    }

    @ViewBuilder
    private var connectionsLink: some View {
        let countLabel = "\(metrics.activeSessions) 连接"
        if let onTapConnections {
            Button(action: onTapConnections) {
                HStack(spacing: 4) {
                    Text(countLabel)
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(connectionsHovered ? theme.accentText : theme.secondaryInk)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(connectionsHovered ? theme.accentText : theme.secondaryInk)
                        .accessibilityHidden(true)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                #if os(macOS)
                .background(
                    connectionsHovered ? theme.hoverSurface : Color.clear,
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
                #elseif os(iOS)
                .frame(minHeight: 44)
                #endif
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            #if os(macOS)
            .onHover { isConnectionsHovered = $0 }
            #endif
            .accessibilityLabel("查看 \(countLabel)")
        } else {
            Text(countLabel)
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
        }
    }
}
#endif
