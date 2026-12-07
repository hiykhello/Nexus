#if os(macOS)
import AppKit
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Native macOS `.window`-style MenuBarExtra popover with flattened hairline dividers,
/// Routing Scheme quick switcher, `display_name` rendering, and conditional `RawConfigActiveBanner`.
struct MenuBarPopoverView: View {
    @Bindable var model: NexusAppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerSection
            MiniTransitStrip(
                isRunning: model.isRunning,
                inboundLabel: model.miniTransitInboundLabel,
                outboundMode: model.outboundMode,
                activeExit: model.activeExitDisplayName,
                activeRttMs: model.activeGroupRttMs
            )
            if let storageErr = model.storageErrorMessage, !storageErr.isEmpty {
                ActionErrorBanner(
                    message: storageErr,
                    flush: false,
                    onRetry: { Task { await model.loadWorkspaceState() } },
                    onDismiss: nil
                )
            }
            if let rawConfig = model.workspace.activeRawConfig {
                RawConfigActiveBanner(
                    configName: rawConfig.displayName,
                    onExit: { Task { await model.exitRawConfigMode() } }
                )
            }
            if let err = model.actionErrorMessage, !err.isEmpty, err != model.storageErrorMessage {
                ActionErrorBanner(
                    message: err,
                    flush: false,
                    onRetry: {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    },
                    onDismiss: { model.clearActionError() }
                )
            }
            Divider()
            modeAndSchemeSection
            PopoverThroughputStrip(model: model)
            Divider()
            if let group = model.primaryGroup {
                quickGroupSection(group)
            } else {
                emptyGroupHint
            }
            Divider()
            quickActionsFooter
        }
        .padding(14)
        .frame(minWidth: 300, idealWidth: 320, maxWidth: 360)
        .background(theme.canvasBackground)
        .task {
            await model.refreshStatus()
            await model.refreshGroupsAndMetrics()
        }
    }

    private var headerSection: some View {
        let subtitle = model.transitInboundLabel
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("Nexus")
                        .font(.headline)
                    StatusBadgeView(
                        isOnline: model.isRunning && model.runtimeComponents.allHealthy,
                        label: !model.isRunning ? "未连接" : (model.runtimeComponents.allHealthy ? "运行中" : "异常")
                    )
                }
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 6)
            Button {
                Task {
                    if model.isRunning {
                        await model.reloadConfig()
                    } else {
                        await model.refreshStatus()
                        await model.refreshGroupsAndMetrics()
                    }
                }
            } label: {
                Image(systemName: model.isRunning ? "arrow.triangle.2.circlepath" : "arrow.clockwise")
                    .font(.subheadline.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .help(model.isRunning ? "重载配置" : "刷新状态")
            .accessibilityLabel(model.isRunning ? "重载配置" : "刷新状态")
        }
    }

    private var modeAndSchemeSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("出站模式")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if !model.workspace.routingSchemes.isEmpty {
                    Menu {
                        ForEach(model.workspace.routingSchemes) { scheme in
                            Button {
                                Task { await model.selectRoutingScheme(scheme.id) }
                            } label: {
                                if scheme.id == model.workspace.activeRoutingSchemeId {
                                    Label(scheme.name, systemImage: "checkmark")
                                } else {
                                    Text(scheme.name)
                                }
                            }
                        }
                    } label: {
                        Label(model.activeRoutingSchemeName, systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.caption2.weight(.medium))
                            .lineLimit(1)
                    }
                    .menuStyle(.borderlessButton)
                }
            }
            Picker("出站模式", selection: Binding(
                get: { model.outboundMode },
                set: { mode in Task { await model.setOutboundMode(mode) } }
            )) {
                Text("规则").tag("rule")
                Text("全局").tag("global")
                Text("直连").tag("direct")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
    }

    private func quickGroupSection(_ group: OutboundGroupSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(group.displayTitle)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(group.displayTitle)
                Spacer(minLength: 4)
                RttPillView(latencyMs: model.activeGroupRttMs, state: model.isRunning ? "up" : "idle")
            }
            Picker("当前出站", selection: Binding(
                get: { group.active },
                set: { member in Task { await model.selectMember(group: group.tag, member: member) } }
            )) {
                ForEach(group.members) { member in
                    let rtt = GroupLatencySummary.effectiveLatency(member)
                    Text(rtt.map { "\(member.displayTitle) (\($0) ms)" } ?? member.displayTitle)
                        .tag(member.name)
                }
            }
            .labelsHidden()
            .disabled(!group.supportsManualSelection)
        }
    }

    private var emptyGroupHint: some View {
        HStack(spacing: 8) {
            Image(systemName: model.isRunning ? "arrow.triangle.branch" : "bolt.slash")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(model.isRunning ? "暂无策略组" : "未连接")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    private var quickActionsFooter: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                Button {
                    Task { await model.flushFakeIpCache() }
                } label: {
                    Label("刷新 FakeIP", systemImage: "sparkles")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(!model.isRunning)

                Button {
                    openWindow(id: "dashboard")
                    NSApp.activate()
                } label: {
                    Label("控制台", systemImage: "macwindow")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(NexusProminentButtonStyle())
            }

            HStack {
                SettingsLink {
                    Label("设置…", systemImage: "gearshape")
                }
                .buttonStyle(.borderless)
                Button {
                    model.openCommandPalette()
                    openWindow(id: "dashboard")
                    NSApp.activate()
                } label: {
                    Label("命令 · ⌘K", systemImage: "magnifyingglass")
                }
                .buttonStyle(.borderless)
                .keyboardShortcut("k", modifiers: .command)
                Spacer()
                Button("退出", role: .destructive) {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
            }
            .font(.caption)
        }
    }
}

private struct PopoverThroughputStrip: View {
    var model: NexusAppModel
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        HStack(spacing: 8) {
            LiveRateLabel(text: NexusByteFormat.rate(model.rxRateBytesPerSec), systemImage: "arrow.down", tint: theme.rxLine)
            LiveRateLabel(text: NexusByteFormat.rate(model.txRateBytesPerSec), systemImage: "arrow.up", tint: theme.txLine)
            Spacer(minLength: 4)
            Text("\(model.metrics.activeSessions) 连接")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(.vertical, 2)
    }
}
#endif
