import Foundation

/// Pure user-facing display formatters and optimistic state-transition helpers shared by
/// macOS/iOS SwiftUI surfaces and unit tests (zero raw SDK/IPC/storage jargon).
public enum NexusDisplayCopy {
    public static func coreStateTitle(_ rawState: String) -> String {
        switch rawState.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "running", "online", "connected":
            return "运行中"
        case "starting", "reloading":
            return "启动中"
        case "stopping":
            return "停止中"
        case "degraded":
            return "降级运行"
        case "error", "failed":
            return "异常"
        case "stopped", "idle", "offline", "":
            return "未连接"
        default:
            return rawState
        }
    }

    public static func outboundModeTitle(_ rawMode: String) -> String {
        switch rawMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "rule":
            return "规则"
        case "global":
            return "全局"
        case "direct":
            return "直连"
        default:
            return rawMode.isEmpty ? "规则" : rawMode
        }
    }

    public static func connectionInboundLabel(inbound: String, listener: Int) -> String {
        let trimmed = inbound.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return listener > 0 ? "入站 #\(listener)" : "本地入站"
    }

    public static func restartReasonTitle(_ rawReason: String) -> String {
        switch rawReason.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "listeners", "inbounds": return "监听入站"
        case "dns": return "DNS 引擎"
        case "tun": return "TUN 隧道"
        case "workers": return "工作线程"
        case "control", "control_api": return "控制接口"
        default:
            let trimmed = rawReason.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "配置变更" : trimmed
        }
    }

    public static func restartRequiredSummary(reasons: [String]) -> String {
        let labels = reasons.map(restartReasonTitle).filter { !$0.isEmpty }
        if labels.isEmpty { return "需重启生效" }
        return "需重启 · \(labels.joined(separator: " / "))"
    }

    public static func componentStatusLabel(name: String, health: ComponentHealthSnapshot) -> String {
        if health.state.lowercased() == "disabled" { return "\(name) · 关闭" }
        if health.healthy {
            return health.count > 0 ? "\(name) · \(health.count) 活跃" : "\(name) · 正常"
        }
        let state = health.state.isEmpty ? "异常" : health.state
        return "\(name) · \(state)"
    }

    public static func friendlyErrorMessage(_ error: Error) -> String {
        if let dbError = error as? NexusDatabaseError {
            switch dbError {
            case .unsupportedSchemaVersion(let ver):
                return "数据版本不兼容（v\(ver)，需 v\(NexusClientDatabase.schemaVersion)）"
            case .corruptSchema:
                return "本地数据损坏或不完整"
            case .sqlite, .invalidUTF8, .encodingFailed:
                return "本地存储读写失败"
            }
        }
        if let httpError = error as? HttpControlError {
            switch httpError {
            case .invalidURL:
                return "控制地址无效"
            case .invalidResponse:
                return "控制响应无效"
            case .httpStatus(let code, _):
                switch code {
                case 401, 403:
                    return "凭据无效 · 检查钥匙串"
                case 404:
                    return "操作不支持"
                case 500...599:
                    return "核心请求失败"
                default:
                    return "请求失败（\(code)）"
                }
            }
        }
        if let urlError = error as? URLError {
            switch urlError.code {
            case .cannotConnectToHost, .networkConnectionLost, .notConnectedToInternet:
                return "无法连接核心"
            case .timedOut:
                return "连接超时"
            case .cancelled:
                return "已取消"
            default:
                return "网络异常"
            }
        }
        let desc = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        return desc.isEmpty ? "操作失败" : desc
    }
}

/// Deterministic optimistic state-transition helper with monotonic generation tokens
/// guaranteeing exact rollback and rejecting stale responses from overlapping async calls.
public struct OptimisticTransition<Value: Equatable & Sendable>: Sendable, Equatable {
    public private(set) var current: Value
    public private(set) var pendingFrom: Value?
    public private(set) var generation: UInt64

    public init(initial: Value) {
        self.current = initial
        self.pendingFrom = nil
        self.generation = 0
    }

    @discardableResult
    public mutating func begin(to target: Value) -> (previous: Value, generation: UInt64) {
        let baseline = pendingFrom ?? current
        generation &+= 1
        pendingFrom = baseline
        current = target
        return (baseline, generation)
    }

    public mutating func syncConfirmed(_ confirmed: Value) {
        current = confirmed
        pendingFrom = nil
    }

    @discardableResult
    public mutating func commit(_ confirmed: Value, for token: UInt64? = nil) -> Bool {
        if let token, token != generation { return false }
        current = confirmed
        pendingFrom = nil
        return true
    }

    @discardableResult
    public mutating func rollback(for token: UInt64? = nil) -> Value? {
        if let token, token != generation { return nil }
        if let previous = pendingFrom {
            current = previous
        }
        pendingFrom = nil
        return current
    }
}

/// Normalizes a section raw value when transitioning an adaptive container into a compact tab bar
/// that displays a primary subset of sections, preventing untagged-tab stranding.
public enum CompactTabNormalizer {
    public static func normalize<Section: Equatable>(
        selected: Section,
        compactTabs: [Section],
        fallback: Section
    ) -> Section {
        compactTabs.contains(selected) ? selected : fallback
    }
}
