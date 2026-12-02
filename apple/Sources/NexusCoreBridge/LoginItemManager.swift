import Foundation
#if os(macOS) && canImport(ServiceManagement)
import ServiceManagement
#endif

public enum LoginItemStatus: String, Sendable, Equatable {
    case enabled
    case requiresApproval
    case notRegistered
    case notFound
    case unsupported

    public var summaryText: String {
        switch self {
        case .enabled: return "已启用"
        case .requiresApproval: return "待系统批准"
        case .notRegistered: return "未注册"
        case .notFound: return "未找到"
        case .unsupported: return "不支持"
        }
    }
}

public enum LoginItemManager {
    public static func currentStatus() -> LoginItemStatus {
        #if os(macOS) && canImport(ServiceManagement)
        return mapStatus(SMAppService.mainApp.status)
        #else
        return .unsupported
        #endif
    }

    public static func register() throws {
        #if os(macOS) && canImport(ServiceManagement)
        try SMAppService.mainApp.register()
        #endif
    }

    public static func unregister() async throws {
        #if os(macOS) && canImport(ServiceManagement)
        try await SMAppService.mainApp.unregister()
        #endif
    }

    #if os(macOS) && canImport(ServiceManagement)
    public static func mapStatus(_ status: SMAppService.Status) -> LoginItemStatus {
        switch status {
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        case .notRegistered: return .notRegistered
        case .notFound: return .notFound
        @unknown default: return .unsupported
        }
    }
    #endif
}
