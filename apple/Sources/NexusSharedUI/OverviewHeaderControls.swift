#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Shared Overview hero status + mode & routing scheme switcher for both macOS and iOS.
public struct OverviewHeaderControls: View {
    public let activeProfileName: String
    public let activeProfileKind: String
    public let isRunning: Bool
    public let statusSummary: String
    public let workspaceSummary: String
    public let outboundMode: String
    public let routingSchemes: [WorkspaceRoutingScheme]
    public let activeRoutingSchemeId: String
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot
    public let cacheActionMessage: String?
    public let actionErrorMessage: String?
    public let showPrimaryRefreshActions: Bool
    public let onSelectMode: (String) -> Void
    public let onSelectRoutingScheme: (String) -> Void
    public let onRefresh: (() -> Void)?
    public let onReload: (() -> Void)?
    public let onDismissError: () -> Void
    public let onRetryError: (() -> Void)?

    public init(
        activeProfileName: String,
        activeProfileKind: String = "",
        isRunning: Bool,
        statusSummary: String,
        workspaceSummary: String,
        outboundMode: String,
        routingSchemes: [WorkspaceRoutingScheme] = [],
        activeRoutingSchemeId: String = "",
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        cacheActionMessage: String? = nil,
        actionErrorMessage: String? = nil,
        showPrimaryRefreshActions: Bool = false,
        onSelectMode: @escaping (String) -> Void,
        onSelectRoutingScheme: @escaping (String) -> Void = { _ in },
        onRefresh: (() -> Void)? = nil,
        onReload: (() -> Void)? = nil,
        onDismissError: @escaping () -> Void = {},
        onRetryError: (() -> Void)? = nil
    ) {
        self.activeProfileName = activeProfileName
        self.activeProfileKind = activeProfileKind
        self.isRunning = isRunning
        self.statusSummary = statusSummary
        self.workspaceSummary = workspaceSummary
        self.outboundMode = outboundMode
        self.routingSchemes = routingSchemes
        self.activeRoutingSchemeId = activeRoutingSchemeId
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
        self.cacheActionMessage = cacheActionMessage
        self.actionErrorMessage = actionErrorMessage
        self.showPrimaryRefreshActions = showPrimaryRefreshActions
        self.onSelectMode = onSelectMode
        self.onSelectRoutingScheme = onSelectRoutingScheme
        self.onRefresh = onRefresh
        self.onReload = onReload
        self.onDismissError = onDismissError
        self.onRetryError = onRetryError
    }

    private var hasFooterRow: Bool {
        (showPrimaryRefreshActions && (onRefresh != nil || onReload != nil))
            || (cacheActionMessage?.isEmpty == false)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 12) {
                    titleBlock
                    Spacer(minLength: 8)
                    HStack(spacing: 8) {
                        schemePicker
                        modePicker
                            .frame(minWidth: 168, idealWidth: 196, maxWidth: 224)
                    }
                }
                VStack(alignment: .leading, spacing: 8) {
                    titleBlock
                    HStack(spacing: 8) {
                        schemePicker
                        modePicker
                    }
                }
            }

            if isRunning && (restartRequired || !components.allHealthy) {
                RuntimeHealthNoticeBanner(
                    restartRequired: restartRequired,
                    restartReasons: restartReasons,
                    components: components
                )
            }

            if let err = actionErrorMessage, !err.isEmpty {
                ActionErrorBanner(
                    message: err,
                    flush: true,
                    onRetry: onRetryError,
                    onDismiss: onDismissError
                )
            }

            if hasFooterRow {
                actionStrip
            }
        }
        .bentoCard(padding: 14)
    }

    @ViewBuilder
    private var schemePicker: some View {
        if !routingSchemes.isEmpty {
            let activeName = routingSchemes.first(where: { $0.id == activeRoutingSchemeId })?.name
                ?? routingSchemes.first?.name ?? "默认分流"
            Menu {
                ForEach(routingSchemes) { scheme in
                    Button {
                        onSelectRoutingScheme(scheme.id)
                    } label: {
                        if scheme.id == activeRoutingSchemeId {
                            Label(scheme.name, systemImage: "checkmark")
                        } else {
                            Text(scheme.name)
                        }
                    }
                }
            } label: {
                Label(activeName, systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .buttonStyle(.bordered)
            .accessibilityLabel("路由方案")
        }
    }

    private static let redundantStates: Set<String> = ["未连接", "运行中", "已连接", "离线", "在线"]

    private var detailSubtitle: String {
        let trimmedStatus = statusSummary.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedWorkspace = workspaceSummary.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedStatus.isEmpty || Self.redundantStates.contains(trimmedStatus) {
            return trimmedWorkspace.isEmpty ? trimmedStatus : trimmedWorkspace
        }
        return trimmedWorkspace.isEmpty ? trimmedStatus : "\(trimmedStatus) · \(trimmedWorkspace)"
    }

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Text(activeProfileName)
                    .font(.title2.weight(.bold))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .nexusTooltip(activeProfileName)
                StatusBadgeView(
                    isOnline: isRunning && components.allHealthy,
                    label: !isRunning ? "离线" : (components.allHealthy ? "在线" : "异常")
                )
            }
            Text(detailSubtitle)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
    }

    private var modePicker: some View {
        Picker("出站模式", selection: Binding(
            get: { outboundMode },
            set: { onSelectMode($0) }
        )) {
            Text("规则").tag("rule")
            Text("全局").tag("global")
            Text("直连").tag("direct")
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: outboundMode)
        #endif
    }

    private var actionStrip: some View {
        HStack(spacing: 8) {
            if showPrimaryRefreshActions, let onRefresh {
                Button(action: onRefresh) {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .buttonStyle(NexusProminentButtonStyle())
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
            }
            if showPrimaryRefreshActions, let onReload {
                Button(action: onReload) {
                    Label("重载", systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.bordered)
                .disabled(!isRunning)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
            }
            Spacer(minLength: 4)
            if let msg = cacheActionMessage, !msg.isEmpty {
                Text(msg)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }
}

/// Concise flat runtime-health and restart-required notice leaf embedded inside `OverviewHeaderControls`.
private struct RuntimeHealthNoticeBanner: View {
    let restartRequired: Bool
    let restartReasons: [String]
    let components: RuntimeComponentsSnapshot
    @Environment(\.nexusTheme) private var theme

    private var isDegraded: Bool { !components.allHealthy }

    private var accent: Color { isDegraded ? theme.danger : theme.warning }

    private var titleText: String {
        if isDegraded && restartRequired { return "部分异常 · 需重启" }
        if isDegraded { return "部分异常" }
        return "需重启生效"
    }

    private var detailText: String {
        var parts: [String] = []
        if restartRequired && !restartReasons.isEmpty {
            let names = restartReasons.map(NexusDisplayCopy.restartReasonTitle)
            parts.append(names.joined(separator: "、"))
        }
        let degraded = components.degradedSummaries
        if !degraded.isEmpty {
            parts.append(degraded.joined(separator: " · "))
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Image(systemName: isDegraded ? "exclamationmark.octagon.fill" : "arrow.clockwise.circle.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)
                    .accessibilityHidden(true)
                Text(titleText)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)
                Spacer(minLength: 4)
            }
            if !detailText.isEmpty {
                Text(detailText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            if isDegraded {
                HStack(spacing: 6) {
                    componentChip(name: "入站", health: components.listeners)
                    componentChip(name: "DNS", health: components.dns)
                    componentChip(name: "TUN", health: components.tun)
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(accent.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .accessibilityElement(children: .combine)
    }

    private func componentChip(name: String, health: ComponentHealthSnapshot) -> some View {
        let tint = health.healthy ? theme.secondaryInk : theme.danger
        return Text(NexusDisplayCopy.componentStatusLabel(name: name, health: health))
            .font(.caption2.weight(.medium).monospacedDigit())
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(
                health.healthy ? theme.wellSurface : theme.danger.opacity(0.16),
                in: Capsule()
            )
    }
}
#endif
