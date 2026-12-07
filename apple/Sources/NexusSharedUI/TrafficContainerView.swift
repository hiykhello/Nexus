#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Subtab selector for the canonical `Traffic` (`流量`) tab (`Connections | Logs`).
public enum TrafficSubtab: String, CaseIterable, Identifiable, Sendable {
    case connections = "连接"
    case logs = "日志"
    public var id: String { rawValue }
}

/// Unified `Traffic` (`流量`) container switching cleanly between active `Connections` and live `Logs`.
public struct TrafficContainerView: View {
    @Binding public var subtab: TrafficSubtab
    public let connections: [ActiveConnectionSnapshot]
    public let selectedDetail: ActiveConnectionSnapshot?
    public let logs: [LogRingEntry]
    @Binding public var logLevel: String
    @Binding public var logDomainFilter: String
    @Binding public var logSearch: String
    public let isStreamingLogs: Bool
    public let isLogsPaused: Bool
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onRefreshConnections: () -> Void
    public let onInspectConnection: (String) -> Void
    public let onDismissConnectionDetail: () -> Void
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onCloseConnection: (String) -> Void
    public let onCloseAllConnections: () -> Void
    public let onApplyLogLevel: (String) -> Void
    public let onRefreshLogs: @MainActor () async -> Void
    public let onClearLogs: () -> Void
    public let onToggleLogPause: (() -> Void)?
    public let onExportLogs: ((String) -> Void)?

    public init(
        subtab: Binding<TrafficSubtab>,
        connections: [ActiveConnectionSnapshot],
        selectedDetail: ActiveConnectionSnapshot?,
        logs: [LogRingEntry],
        logLevel: Binding<String>,
        logDomainFilter: Binding<String>,
        logSearch: Binding<String>,
        isStreamingLogs: Bool = false,
        isLogsPaused: Bool = false,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onRefreshConnections: @escaping () -> Void,
        onInspectConnection: @escaping (String) -> Void,
        onDismissConnectionDetail: @escaping () -> Void = {},
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onCloseConnection: @escaping (String) -> Void,
        onCloseAllConnections: @escaping () -> Void,
        onApplyLogLevel: @escaping (String) -> Void,
        onRefreshLogs: @escaping @MainActor () async -> Void,
        onClearLogs: @escaping () -> Void,
        onToggleLogPause: (() -> Void)? = nil,
        onExportLogs: ((String) -> Void)? = nil
    ) {
        self._subtab = subtab
        self.connections = connections
        self.selectedDetail = selectedDetail
        self.logs = logs
        self._logLevel = logLevel
        self._logDomainFilter = logDomainFilter
        self._logSearch = logSearch
        self.isStreamingLogs = isStreamingLogs
        self.isLogsPaused = isLogsPaused
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onRefreshConnections = onRefreshConnections
        self.onInspectConnection = onInspectConnection
        self.onDismissConnectionDetail = onDismissConnectionDetail
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onCloseConnection = onCloseConnection
        self.onCloseAllConnections = onCloseAllConnections
        self.onApplyLogLevel = onApplyLogLevel
        self.onRefreshLogs = onRefreshLogs
        self.onClearLogs = onClearLogs
        self.onToggleLogPause = onToggleLogPause
        self.onExportLogs = onExportLogs
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Picker("流量视图", selection: $subtab) {
                ForEach(TrafficSubtab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding([.horizontal, .top])

            switch subtab {
            case .connections:
                ConnectionsView(
                    connections: connections,
                    selectedDetail: selectedDetail,
                    focusSearchTrigger: focusSearchTrigger,
                    shouldAutoFocusSearch: shouldAutoFocusSearch,
                    onConsumeSearchFocus: onConsumeSearchFocus,
                    onRefresh: onRefreshConnections,
                    onInspect: onInspectConnection,
                    onDismissDetail: onDismissConnectionDetail,
                    onDiagnoseDomain: onDiagnoseDomain,
                    onClose: onCloseConnection,
                    onCloseAll: onCloseAllConnections
                )
            case .logs:
                LogsPane(
                    logs: logs,
                    logLevel: $logLevel,
                    logDomainFilter: $logDomainFilter,
                    logSearch: $logSearch,
                    isStreaming: isStreamingLogs,
                    isPaused: isLogsPaused,
                    focusSearchTrigger: focusSearchTrigger,
                    shouldAutoFocusSearch: shouldAutoFocusSearch,
                    onConsumeSearchFocus: onConsumeSearchFocus,
                    onApplyLevel: onApplyLogLevel,
                    onRefresh: onRefreshLogs,
                    onClear: onClearLogs,
                    onTogglePause: onToggleLogPause,
                    onExport: onExportLogs
                )
            }
        }
    }
}
#endif
