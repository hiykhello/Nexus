#if os(macOS)
import AppKit
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Ultra-clean Apple-native macOS MenuBarExtra popover:
/// status + switch toggle, segmented mode picker, active group node picker (zero `"Proxy"` noise),
/// conditional active raw-config / error notice, and open window + quit footer.
struct MenuBarPopoverView: View {
    @Bindable var model: NexusAppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.nexusTheme) private var theme

    private var statusDotColor: Color {
        if !model.isRunning { return theme.secondaryInk }
        return model.runtimeComponents.allHealthy ? theme.signalEmerald : theme.danger
    }

    private var statusLabel: String {
        if !model.isRunning { return "已停止" }
        return model.runtimeComponents.allHealthy ? "运行中" : "部分异常"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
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
            modePickerSection
            Divider()
            if let group = model.primaryGroup {
                activeGroupSection(group)
            } else {
                emptyGroupHint
            }
            Divider()
            footerSection
        }
        .padding(14)
        .frame(minWidth: 280, idealWidth: 300, maxWidth: 340)
        .background(theme.canvasBackground)
        .task {
            await model.refreshStatus()
            await model.refreshGroupsAndMetrics()
        }
    }

    private var headerSection: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(statusDotColor)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text("Nexus")
                    .font(.headline)
                HStack(spacing: 6) {
                    Text(statusLabel)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(theme.secondaryInk)
                    if model.isRunning {
                        Text(NexusDisplayCopy.uptimeText(seconds: model.uptimeSeconds))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(theme.secondaryInk)
                    }
                }
            }
            Spacer(minLength: 8)
            Toggle(isOn: Binding(
                get: { model.isRunning },
                set: { next in
                    guard next != model.isRunning else { return }
                    Task { await model.setServiceRunning(next) }
                }
            )) {
                Text(model.isRunning ? "停止" : "启动")
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .labelsHidden()
            .accessibilityLabel(model.isRunning ? "停止服务" : "启动服务")
        }
    }

    private var modePickerSection: some View {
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

    private func activeGroupSection(_ group: OutboundGroupSnapshot) -> some View {
        let isSoleCanonicalDefault = model.effectiveGroups.count <= 1
            && NexusDisplayCopy.isCanonicalProxyGroup(tag: group.tag, displayName: group.displayName)
        let sectionLabel = isSoleCanonicalDefault ? "节点" : NexusDisplayCopy.groupDisplayTitle(group)
        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(sectionLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if let rtt = model.activeGroupRttMs, rtt >= 0 {
                    Text("\(rtt) ms")
                        .font(.caption.weight(.medium).monospacedDigit())
                        .foregroundStyle(theme.rttColor(latencyMs: rtt, state: model.isRunning ? "up" : "idle"))
                        .accessibilityLabel("延迟 \(rtt) 毫秒")
                }
            }
            Picker("当前出站", selection: Binding(
                get: { group.active },
                set: { member in Task { await model.selectMember(group: group.tag, member: member) } }
            )) {
                ForEach(group.members) { member in
                    let title = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
                    let rtt = GroupLatencySummary.effectiveLatency(member)
                    Text(rtt.map { "\(title) (\($0) ms)" } ?? title)
                        .tag(member.name)
                }
            }
            .labelsHidden()
            .disabled(!group.supportsManualSelection)
        }
    }

    private var emptyGroupHint: some View {
        Text(model.isRunning ? "暂无节点" : "未连接")
            .font(.caption)
            .foregroundStyle(theme.secondaryInk)
            .padding(.vertical, 2)
    }

    private var footerSection: some View {
        HStack {
            Button {
                openWindow(id: "dashboard")
                NSApp.activate()
            } label: {
                Label("打开主窗口", systemImage: "macwindow")
            }
            .buttonStyle(.borderless)
            Spacer(minLength: 8)
            Button("退出", role: .destructive) {
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
        }
        .font(.subheadline)
    }
}
#endif
