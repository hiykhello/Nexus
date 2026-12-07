#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge
import NexusSharedUI

/// Command Palette quick actions and command dispatch for `NexusAppModel`.
extension NexusAppModel {
    func commandPaletteQuickActions(allowedSections: [AppSection] = AppSection.allCases) -> [CommandPaletteAction] {
        var actions: [CommandPaletteAction] = [
            CommandPaletteAction(id: "mode.rule", title: "规则模式", subtitle: "按路由方案", systemImage: "arrow.triangle.branch"),
            CommandPaletteAction(id: "mode.global", title: "全局模式", subtitle: "主出口转发", systemImage: "globe"),
            CommandPaletteAction(id: "mode.direct", title: "直连模式", subtitle: "全部直连", systemImage: "arrow.right.circle"),
            CommandPaletteAction(id: "core.reload", title: "重载配置", subtitle: "应用当前配置", systemImage: "arrow.triangle.2.circlepath", shortcutHint: "⌘R"),
            CommandPaletteAction(id: "cache.fakeip", title: "刷新 FakeIP", subtitle: "清理映射", systemImage: "sparkles"),
            CommandPaletteAction(id: "cache.dns", title: "清 DNS 缓存", subtitle: "清理缓存", systemImage: "trash"),
        ]
        for scheme in workspace.routingSchemes {
            actions.append(CommandPaletteAction(
                id: "scheme.\(scheme.id)",
                title: "方案：\(scheme.name)",
                subtitle: scheme.id == workspace.activeRoutingSchemeId ? "当前方案" : "切换方案",
                systemImage: "point.3.connected.trianglepath.dotted"
            ))
        }
        if let primary = primaryGroup {
            actions.append(CommandPaletteAction(
                id: "probe.primary",
                title: "测速 · \(primary.displayTitle)",
                subtitle: "整组测速",
                systemImage: "bolt.horizontal"
            ))
        }
        for section in allowedSections {
            actions.append(CommandPaletteAction(
                id: "nav.\(section.rawValue)",
                title: "前往 \(section.rawValue)",
                subtitle: "切换视图",
                systemImage: section.systemImage
            ))
        }
        for preset in NexusThemePreset.allCases {
            actions.append(CommandPaletteAction(
                id: "theme.\(preset.rawValue)",
                title: "主题：\(preset.displayTitle)",
                subtitle: "切换外观",
                systemImage: "paintpalette"
            ))
        }
        return actions
    }

    func runCommandPaletteAction(_ actionID: String, allowedSections: [AppSection] = AppSection.allCases) {
        switch actionID {
        case "mode.rule":
            Task { await setOutboundMode("rule") }
        case "mode.global":
            Task { await setOutboundMode("global") }
        case "mode.direct":
            Task { await setOutboundMode("direct") }
        case "core.reload":
            Task { await reloadConfig() }
        case "cache.fakeip":
            Task { await flushFakeIpCache() }
        case "cache.dns":
            Task { await clearCache(scope: "dns") }
        case "probe.primary":
            if let tag = primaryGroup?.tag {
                Task { await probeGroup(group: tag) }
            }
        default:
            if actionID.hasPrefix("scheme.") {
                let id = String(actionID.dropFirst(7))
                Task { await selectRoutingScheme(id) }
            } else if actionID.hasPrefix("nav.") {
                let raw = String(actionID.dropFirst(4))
                if let target = AppSection(rawValue: raw), allowedSections.contains(target) {
                    selectedSection = target
                }
            } else if actionID.hasPrefix("theme.") {
                let raw = String(actionID.dropFirst(6))
                setThemePreset(NexusThemePreset.fromStored(raw))
            }
        }
    }

    func openCreateRuleForDomain(_ domain: String) {
        let clean = DomainRouteExplainer.normalizeHost(domain)
        guard !clean.isEmpty else { return }
        pendingRuleDraftDomain = clean
        selectedSection = .routing
        routingSubtab = .schemes
        closeCommandPalette()
    }

    func consumePendingRuleDraftDomain() {
        pendingRuleDraftDomain = nil
    }
}
#endif
