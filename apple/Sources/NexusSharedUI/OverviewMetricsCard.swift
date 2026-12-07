#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Crisp Overview live throughput chart and network summary card shared between macOS and iOS/iPadOS.
public struct OverviewMetricsSection: View {
    public let metrics: MetricsSnapshot
    public let diagnostics: DiagnosticsSnapshot
    public let network: AppleNetworkSnapshot
    public let isRunning: Bool
    public let residentMemoryMiB: Double?
    public let coreMemoryMiB: Double?
    public let memoryBudgetMiB: Int
    public let workers: Int
    public let rxHistory: [Double]
    public let txHistory: [Double]
    public let onsetMarkers: [SparklineOnsetMarker]
    public let rxRateBytesPerSec: Double
    public let txRateBytesPerSec: Double
    @Environment(\.nexusTheme) private var theme

    public init(
        metrics: MetricsSnapshot,
        diagnostics: DiagnosticsSnapshot,
        network: AppleNetworkSnapshot,
        isRunning: Bool = true,
        residentMemoryMiB: Double? = nil,
        coreMemoryMiB: Double? = nil,
        memoryBudgetMiB: Int = 50,
        workers: Int = 1,
        rxHistory: [Double] = [],
        txHistory: [Double] = [],
        onsetMarkers: [SparklineOnsetMarker] = [],
        rxRateBytesPerSec: Double = 0,
        txRateBytesPerSec: Double = 0
    ) {
        self.metrics = metrics
        self.diagnostics = diagnostics
        self.network = network
        self.isRunning = isRunning
        self.residentMemoryMiB = residentMemoryMiB
        self.coreMemoryMiB = coreMemoryMiB
        self.memoryBudgetMiB = memoryBudgetMiB
        self.workers = max(1, workers)
        self.rxHistory = rxHistory
        self.txHistory = txHistory
        self.onsetMarkers = onsetMarkers
        self.rxRateBytesPerSec = rxRateBytesPerSec
        self.txRateBytesPerSec = txRateBytesPerSec
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    Text("实时速率")
                        .font(.subheadline.weight(.semibold))
                    Spacer(minLength: 8)
                    rateSlots
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("实时速率")
                        .font(.subheadline.weight(.semibold))
                    rateSlots
                }
            }
            ThroughputSparklineView(rxSamples: rxHistory, txSamples: txHistory, onsetMarkers: onsetMarkers)
            Divider()
            networkAndTotalsFooter
        }
        .bentoCard(padding: 12)
    }

    private var rateSlots: some View {
        HStack(spacing: 12) {
            LiveRateLabel(text: NexusByteFormat.rate(rxRateBytesPerSec), systemImage: "arrow.down", tint: theme.rxLine)
            LiveRateLabel(text: NexusByteFormat.rate(txRateBytesPerSec), systemImage: "arrow.up", tint: theme.txLine)
        }
    }

    private var connectivitySymbol: String {
        guard network.hasConnectivity else { return "wifi.slash" }
        if network.isExpensive { return "antenna.radiowaves.left.and.right" }
        switch NexusDisplayCopy.networkTypeTitle(for: network) {
        case "Wi-Fi": return "wifi"
        case "蜂窝": return "antenna.radiowaves.left.and.right"
        default: return "network"
        }
    }

    private var networkAndTotalsFooter: some View {
        let netTitle = NexusDisplayCopy.networkTypeTitle(for: network)
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                networkStatusGroup(netTitle)
                Spacer(minLength: 6)
                cumulativeTrafficLabel
            }
            VStack(alignment: .leading, spacing: 6) {
                networkStatusGroup(netTitle)
                cumulativeTrafficLabel
            }
        }
    }

    private func networkStatusGroup(_ netTitle: String) -> some View {
        HStack(spacing: 8) {
            Label(netTitle, systemImage: connectivitySymbol)
                .font(.caption.weight(.medium))
                .foregroundStyle(network.hasConnectivity ? .primary : .secondary)
            Text(network.hasConnectivity ? "正常" : "等待网络")
                .font(.caption2)
                .foregroundStyle(.secondary)
            if network.isExpensive {
                Label("计费网络", systemImage: "cellularbars")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.warning)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(theme.warning.opacity(theme.pillFillOpacity), in: Capsule())
            }
            if network.isConstrained {
                Label("低数据模式", systemImage: "tortoise.fill")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(theme.warning)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(theme.warning.opacity(theme.pillFillOpacity), in: Capsule())
            }
        }
    }

    private var cumulativeTrafficLabel: some View {
        Text("累计 ↓ \(NexusByteFormat.bytes(metrics.downloadBytes)) · ↑ \(NexusByteFormat.bytes(metrics.uploadBytes))")
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
            .lineLimit(1)
    }
}
#endif
