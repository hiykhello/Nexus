#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge
import NexusSharedUI

/// Command Palette quick actions and command dispatch for `NexusAppModel`.
extension NexusAppModel {
    func commandPaletteQuickActions(allowedSections: [AppSection] = AppSection.allCases) -> [CommandPaletteAction] {
        var actions: [CommandPaletteAction] = [
            CommandPaletteAction(id: "mode.rule", title: "规则模式", subtitle: "", systemImage: "arrow.triangle.branch"),
            CommandPaletteAction(id: "mode.global", title: "全局模式", subtitle: "", systemImage: "globe"),
            CommandPaletteAction(id: "mode.direct", title: "直连模式", subtitle: "", systemImage: "arrow.right.circle"),
            CommandPaletteAction(id: "core.reload", title: "重载配置", subtitle: "", systemImage: "arrow.triangle.2.circlepath", shortcutHint: "⌘R"),
            CommandPaletteAction(id: "cache.fakeip", title: "刷新 FakeIP", subtitle: "", systemImage: "sparkles"),
            CommandPaletteAction(id: "cache.dns", title: "清 DNS 缓存", subtitle: "", systemImage: "trash"),
        ]
        for scheme in workspace.routingSchemes {
            actions.append(CommandPaletteAction(
                id: "scheme.\(scheme.id)",
                title: "方案：\(scheme.name)",
                subtitle: scheme.id == workspace.activeRoutingSchemeId ? "当前" : "",
                systemImage: "point.3.connected.trianglepath.dotted"
            ))
        }
        if let primary = primaryGroup {
            actions.append(CommandPaletteAction(
                id: "probe.primary",
                title: "测速 · \(NexusDisplayCopy.groupDisplayTitle(primary))",
                subtitle: "",
                systemImage: "bolt.horizontal"
            ))
        }
        for section in allowedSections {
            actions.append(CommandPaletteAction(
                id: "nav.\(section.rawValue)",
                title: "前往 \(section.rawValue)",
                subtitle: "",
                systemImage: section.systemImage
            ))
        }
        for preset in NexusThemePreset.allCases {
            actions.append(CommandPaletteAction(
                id: "theme.\(preset.rawValue)",
                title: "主题：\(preset.displayTitle)",
                subtitle: "",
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

    func addQuickConnectionRule(host: String, target: String) async {
        let clean = DomainRouteExplainer.normalizeHost(host)
        guard !clean.isEmpty else { return }
        let normalizedTarget = WorkspaceTagGenerator.normalizeTargetRef(target)
        var scheme = workspace.activeRoutingScheme()
        let isIp = clean.contains(":") || clean.allSatisfy { $0.isNumber || $0 == "." }
        if isIp {
            let cidr = clean.contains(":") ? "\(clean)/128" : "\(clean)/32"
            if let idx = scheme.rules.firstIndex(where: { !$0.locked && $0.ips == [cidr] && $0.domains.isEmpty }) {
                scheme.rules[idx].target = normalizedTarget
                scheme.rules[idx].enabled = true
            } else {
                scheme.rules.insert(
                    WorkspaceRoutingRule(
                        id: WorkspaceTagGenerator.makeFreshV2ID(prefix: "rule_"),
                        enabled: true,
                        target: normalizedTarget,
                        ips: [cidr]
                    ),
                    at: 0
                )
            }
        } else {
            if let idx = scheme.rules.firstIndex(where: { !$0.locked && $0.domains == [clean] && $0.ips.isEmpty }) {
                scheme.rules[idx].target = normalizedTarget
                scheme.rules[idx].enabled = true
            } else {
                scheme.rules.insert(
                    WorkspaceRoutingRule(
                        id: WorkspaceTagGenerator.makeFreshV2ID(prefix: "rule_"),
                        enabled: true,
                        target: normalizedTarget,
                        domains: [clean]
                    ),
                    at: 0
                )
            }
        }
        await updateRoutingScheme(scheme)
    }
}
#endif
