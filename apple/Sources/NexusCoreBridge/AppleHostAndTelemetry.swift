import Foundation

/// Layer 3 Apple host platform identifier matching `src/provider/workspace_host.cpp`.
public enum AppleHostPlatform: String, Codable, Sendable, Equatable, CaseIterable {
    case desktopMacOS = "desktop-macos"
    case iOS = "ios"
}

/// Canonical multi-inbound host definition matching `src/provider/workspace_types.cppm::HostInboundConfig`.
public struct AppleHostInboundConfig: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tag }
    public var tag: String
    public var type: String
    public var enabled: Bool
    public var listen: String
    public var allowLan: Bool
    public var username: String
    public var password: String
    public var interfaceName: String
    public var deviceMode: String
    public var mtu: Int
    public var inet4Address: String
    public var inet6Address: String
    public var autoRoute: Bool
    public var strictRoute: Bool
    public var routeExcludePrivate: Bool
    public var routeExclude: [String]
    public var endpointIndependentNat: Bool?

    enum CodingKeys: String, CodingKey {
        case tag, type, enabled, listen, username, password, mtu
        case allowLan = "allow_lan"
        case interfaceName = "interface_name"
        case deviceMode = "device_mode"
        case inet4Address = "inet4_address"
        case inet6Address = "inet6_address"
        case autoRoute = "auto_route"
        case strictRoute = "strict_route"
        case routeExcludePrivate = "route_exclude_private"
        case routeExclude = "route_exclude"
        case endpointIndependentNat = "endpoint_independent_nat"
    }

    public init(
        tag: String,
        type: String,
        enabled: Bool = true,
        listen: String = "",
        allowLan: Bool = false,
        username: String = "",
        password: String = "",
        interfaceName: String = "",
        deviceMode: String = "",
        mtu: Int = 1500,
        inet4Address: String = "",
        inet6Address: String = "",
        autoRoute: Bool = false,
        strictRoute: Bool = false,
        routeExcludePrivate: Bool = true,
        routeExclude: [String] = [],
        endpointIndependentNat: Bool? = nil
    ) {
        self.tag = tag
        self.type = type
        self.enabled = enabled
        self.listen = listen
        self.allowLan = allowLan
        self.username = username
        self.password = password
        self.interfaceName = interfaceName
        self.deviceMode = deviceMode
        self.mtu = mtu
        self.inet4Address = inet4Address
        self.inet6Address = inet6Address
        self.autoRoute = autoRoute
        self.strictRoute = strictRoute
        self.routeExcludePrivate = routeExcludePrivate
        self.routeExclude = routeExclude
        self.endpointIndependentNat = endpointIndependentNat
    }
}

/// Layer 3 macOS desktop host inbound/TUN adapter block matching `DesktopHostConfig` in Core.
public struct AppleDesktopHostSection: Codable, Sendable, Equatable {
    public var enableMixed: Bool
    public var mixedListen: String
    public var enableSocks: Bool
    public var socksListen: String
    public var enableHttp: Bool
    public var httpListen: String
    public var allowLan: Bool
    public var secondLocalListen: String
    public var lanListen: String
    public var lanUsername: String
    public var lanPassword: String
    public var enableTun: Bool
    public var tunInterfaceName: String
    public var tunMtu: Int
    public var tunInet4: String
    public var tunInet6: String
    public var tunAutoRoute: Bool
    public var tunStrictRoute: Bool
    public var tunRouteExclude: [String]
    public var tunRouteExcludePrivate: Bool
    public var tunHttpProxyEnabled: Bool
    public var tunHttpProxyBypass: [String]
    public var bindInterface: String
    public var inet4BindAddress: String
    public var inet6BindAddress: String

    enum CodingKeys: String, CodingKey {
        case enableMixed = "enable_mixed"
        case mixedListen = "mixed_listen"
        case enableSocks = "enable_socks"
        case socksListen = "socks_listen"
        case enableHttp = "enable_http"
        case httpListen = "http_listen"
        case allowLan = "allow_lan"
        case secondLocalListen = "second_local_listen"
        case lanListen = "lan_listen"
        case lanUsername = "lan_username"
        case lanPassword = "lan_password"
        case enableTun = "enable_tun"
        case tunInterfaceName = "tun_interface_name"
        case tunMtu = "tun_mtu"
        case tunInet4 = "tun_inet4"
        case tunInet6 = "tun_inet6"
        case tunAutoRoute = "tun_auto_route"
        case tunStrictRoute = "tun_strict_route"
        case tunRouteExclude = "tun_route_exclude"
        case tunRouteExcludePrivate = "tun_route_exclude_private"
        case tunHttpProxyEnabled = "tun_http_proxy_enabled"
        case tunHttpProxyBypass = "tun_http_proxy_bypass"
        case bindInterface = "bind_interface"
        case inet4BindAddress = "inet4_bind_address"
        case inet6BindAddress = "inet6_bind_address"
    }

    public init(
        enableMixed: Bool = true,
        mixedListen: String = "127.0.0.1:7890",
        enableSocks: Bool = false,
        socksListen: String = "127.0.0.1:10808",
        enableHttp: Bool = false,
        httpListen: String = "127.0.0.1:10809",
        allowLan: Bool = false,
        secondLocalListen: String = "",
        lanListen: String = "",
        lanUsername: String = "",
        lanPassword: String = "",
        enableTun: Bool = false,
        tunInterfaceName: String = "utun",
        tunMtu: Int = AppleTunnelProfile.maxSafeMtu,
        tunInet4: String = "198.18.0.1/30",
        tunInet6: String = "",
        tunAutoRoute: Bool = true,
        tunStrictRoute: Bool = false,
        tunRouteExclude: [String] = [],
        tunRouteExcludePrivate: Bool = true,
        tunHttpProxyEnabled: Bool = false,
        tunHttpProxyBypass: [String] = [],
        bindInterface: String = "",
        inet4BindAddress: String = "",
        inet6BindAddress: String = ""
    ) {
        self.enableMixed = enableMixed
        self.mixedListen = mixedListen
        self.enableSocks = enableSocks
        self.socksListen = socksListen
        self.enableHttp = enableHttp
        self.httpListen = httpListen
        self.allowLan = allowLan
        self.secondLocalListen = secondLocalListen
        self.lanListen = lanListen
        self.lanUsername = lanUsername
        self.lanPassword = lanPassword
        self.enableTun = enableTun
        self.tunInterfaceName = tunInterfaceName
        self.tunMtu = tunMtu
        self.tunInet4 = tunInet4
        self.tunInet6 = tunInet6
        self.tunAutoRoute = tunAutoRoute
        self.tunStrictRoute = tunStrictRoute
        self.tunRouteExclude = tunRouteExclude
        self.tunRouteExcludePrivate = tunRouteExcludePrivate
        self.tunHttpProxyEnabled = tunHttpProxyEnabled
        self.tunHttpProxyBypass = tunHttpProxyBypass
        self.bindInterface = bindInterface
        self.inet4BindAddress = inet4BindAddress
        self.inet6BindAddress = inet6BindAddress
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enableMixed = try c.decodeIfPresent(Bool.self, forKey: .enableMixed) ?? true
        self.mixedListen = try c.decodeIfPresent(String.self, forKey: .mixedListen) ?? "127.0.0.1:7890"
        self.enableSocks = try c.decodeIfPresent(Bool.self, forKey: .enableSocks) ?? false
        self.socksListen = try c.decodeIfPresent(String.self, forKey: .socksListen) ?? "127.0.0.1:10808"
        self.enableHttp = try c.decodeIfPresent(Bool.self, forKey: .enableHttp) ?? false
        self.httpListen = try c.decodeIfPresent(String.self, forKey: .httpListen) ?? "127.0.0.1:10809"
        self.allowLan = try c.decodeIfPresent(Bool.self, forKey: .allowLan) ?? false
        self.secondLocalListen = try c.decodeIfPresent(String.self, forKey: .secondLocalListen) ?? ""
        self.lanListen = try c.decodeIfPresent(String.self, forKey: .lanListen) ?? ""
        self.lanUsername = try c.decodeIfPresent(String.self, forKey: .lanUsername) ?? ""
        self.lanPassword = try c.decodeIfPresent(String.self, forKey: .lanPassword) ?? ""
        self.enableTun = try c.decodeIfPresent(Bool.self, forKey: .enableTun) ?? false
        self.tunInterfaceName = try c.decodeIfPresent(String.self, forKey: .tunInterfaceName) ?? "utun"
        self.tunMtu = try c.decodeIfPresent(Int.self, forKey: .tunMtu) ?? AppleTunnelProfile.maxSafeMtu
        self.tunInet4 = try c.decodeIfPresent(String.self, forKey: .tunInet4) ?? "198.18.0.1/30"
        self.tunInet6 = try c.decodeIfPresent(String.self, forKey: .tunInet6) ?? ""
        self.tunAutoRoute = try c.decodeIfPresent(Bool.self, forKey: .tunAutoRoute) ?? true
        self.tunStrictRoute = try c.decodeIfPresent(Bool.self, forKey: .tunStrictRoute) ?? false
        self.tunRouteExclude = try c.decodeIfPresent([String].self, forKey: .tunRouteExclude) ?? []
        self.tunRouteExcludePrivate = try c.decodeIfPresent(Bool.self, forKey: .tunRouteExcludePrivate) ?? true
        self.tunHttpProxyEnabled = try c.decodeIfPresent(Bool.self, forKey: .tunHttpProxyEnabled) ?? false
        self.tunHttpProxyBypass = try c.decodeIfPresent([String].self, forKey: .tunHttpProxyBypass) ?? []
        self.bindInterface = try c.decodeIfPresent(String.self, forKey: .bindInterface) ?? ""
        self.inet4BindAddress = try c.decodeIfPresent(String.self, forKey: .inet4BindAddress) ?? ""
        self.inet6BindAddress = try c.decodeIfPresent(String.self, forKey: .inet6BindAddress) ?? ""
    }
}

/// Layer 3 Apple local host adapter configuration (`schema_version = 2`; NEVER synced).
/// Enforces iOS NE 50 MiB scale fuse (`max_emitted_outbounds = 512`, max `1024`) vs macOS (`2048`).
public struct AppleHostConfig: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 2
    public static let defaultMacOSMaxEmittedOutbounds = 2048
    public static let defaultIOSMaxEmittedOutbounds = 512
    public static let maxIOSMaxEmittedOutbounds = 1024

    public var schemaVersion: Int
    public var platform: AppleHostPlatform
    public var logLevel: String
    public var logFile: String
    public var workers: Int
    public var workersSpec: String
    public var workersMax: Int
    public var stateDir: String
    public var cacheDir: String
    public var controlSocket: String
    public var controlHttpListen: String
    public var controlBearerFile: String
    public var caFile: String
    public var dnsListen: String
    public var autoDetectInterface: Bool
    public var findProcess: Bool
    public var maxEmittedOutbounds: Int
    public var inbounds: [AppleHostInboundConfig]
    public var desktop: AppleDesktopHostSection

    enum CodingKeys: String, CodingKey {
        case platform, workers, inbounds, desktop
        case schemaVersion = "schema_version"
        case logLevel = "log_level"
        case logFile = "log_file"
        case workersSpec = "workers_spec"
        case workersMax = "workers_max"
        case stateDir = "state_dir"
        case cacheDir = "cache_dir"
        case controlSocket = "control_socket"
        case controlHttpListen = "control_http_listen"
        case controlBearerFile = "control_bearer_file"
        case caFile = "ca_file"
        case dnsListen = "dns_listen"
        case autoDetectInterface = "auto_detect_interface"
        case findProcess = "find_process"
        case maxEmittedOutbounds = "max_emitted_outbounds"
    }

    public static func clampMaxEmittedOutbounds(_ raw: Int?, platform: AppleHostPlatform) -> Int {
        switch platform {
        case .iOS:
            let val = raw ?? defaultIOSMaxEmittedOutbounds
            guard val > 0 else { return defaultIOSMaxEmittedOutbounds }
            return min(max(64, val), maxIOSMaxEmittedOutbounds)
        case .desktopMacOS:
            let val = raw ?? defaultMacOSMaxEmittedOutbounds
            guard val > 0 else { return defaultMacOSMaxEmittedOutbounds }
            return min(max(64, val), 8192)
        }
    }

    public init(
        schemaVersion: Int = AppleHostConfig.currentSchemaVersion,
        platform: AppleHostPlatform = .desktopMacOS,
        logLevel: String = "info",
        logFile: String = "",
        workers: Int = 1,
        workersSpec: String = "",
        workersMax: Int = 0,
        stateDir: String = "",
        cacheDir: String = "",
        controlSocket: String = AppleStoragePaths.macOSControlSocketPath,
        controlHttpListen: String = "127.0.0.1:9090",
        controlBearerFile: String = "",
        caFile: String = "",
        dnsListen: String = "",
        autoDetectInterface: Bool = false,
        findProcess: Bool = false,
        maxEmittedOutbounds: Int? = nil,
        inbounds: [AppleHostInboundConfig] = [],
        desktop: AppleDesktopHostSection = AppleDesktopHostSection()
    ) {
        self.schemaVersion = schemaVersion
        self.platform = platform
        self.logLevel = logLevel
        self.logFile = logFile
        self.workers = max(1, workers)
        self.workersSpec = workersSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        self.workersMax = max(0, workersMax)
        self.stateDir = stateDir
        self.cacheDir = cacheDir
        self.controlSocket = controlSocket
        self.controlHttpListen = controlHttpListen
        self.controlBearerFile = controlBearerFile
        self.caFile = caFile
        self.dnsListen = dnsListen
        self.autoDetectInterface = autoDetectInterface
        self.findProcess = findProcess
        self.maxEmittedOutbounds = Self.clampMaxEmittedOutbounds(maxEmittedOutbounds, platform: platform)
        self.inbounds = inbounds
        self.desktop = desktop
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let ver = try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? Self.currentSchemaVersion
        guard ver == Self.currentSchemaVersion else {
            throw WorkspaceSchemaError.unsupportedSchemaVersion(ver)
        }
        let decodedPlatform = try c.decodeIfPresent(AppleHostPlatform.self, forKey: .platform) ?? .desktopMacOS
        self.schemaVersion = ver
        self.platform = decodedPlatform
        self.logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "info"
        self.logFile = try c.decodeIfPresent(String.self, forKey: .logFile) ?? ""
        self.workers = max(1, try c.decodeIfPresent(Int.self, forKey: .workers) ?? 1)
        self.workersSpec = (try c.decodeIfPresent(String.self, forKey: .workersSpec) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        self.workersMax = max(0, try c.decodeIfPresent(Int.self, forKey: .workersMax) ?? 0)
        self.stateDir = try c.decodeIfPresent(String.self, forKey: .stateDir) ?? ""
        self.cacheDir = try c.decodeIfPresent(String.self, forKey: .cacheDir) ?? ""
        self.controlSocket = try c.decodeIfPresent(String.self, forKey: .controlSocket) ?? AppleStoragePaths.macOSControlSocketPath
        self.controlHttpListen = try c.decodeIfPresent(String.self, forKey: .controlHttpListen) ?? "127.0.0.1:9090"
        self.controlBearerFile = try c.decodeIfPresent(String.self, forKey: .controlBearerFile) ?? ""
        self.caFile = try c.decodeIfPresent(String.self, forKey: .caFile) ?? ""
        self.dnsListen = try c.decodeIfPresent(String.self, forKey: .dnsListen) ?? ""
        self.autoDetectInterface = try c.decodeIfPresent(Bool.self, forKey: .autoDetectInterface) ?? false
        self.findProcess = try c.decodeIfPresent(Bool.self, forKey: .findProcess) ?? false
        let rawMax = try c.decodeIfPresent(Int.self, forKey: .maxEmittedOutbounds)
        self.maxEmittedOutbounds = Self.clampMaxEmittedOutbounds(rawMax, platform: decodedPlatform)
        self.inbounds = try c.decodeIfPresent([AppleHostInboundConfig].self, forKey: .inbounds) ?? []
        self.desktop = try c.decodeIfPresent(AppleDesktopHostSection.self, forKey: .desktop) ?? AppleDesktopHostSection()
    }

    public mutating func applyResolvedPaths(_ paths: AppleResolvedPaths) {
        self.platform = paths.platform
        self.stateDir = paths.stateDir.path
        self.cacheDir = paths.cacheDir.path
        self.logFile = paths.coreLogFile.path
        self.controlSocket = paths.controlSocketPath
        self.maxEmittedOutbounds = Self.clampMaxEmittedOutbounds(maxEmittedOutbounds, platform: paths.platform)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(Self.currentSchemaVersion, forKey: .schemaVersion)
        try c.encode(platform, forKey: .platform)
        try c.encode(logLevel, forKey: .logLevel)
        try c.encode(logFile, forKey: .logFile)
        try c.encode(max(1, workers), forKey: .workers)
        let trimmedSpec = workersSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSpec.isEmpty { try c.encode(trimmedSpec, forKey: .workersSpec) }
        if workersMax > 0 { try c.encode(workersMax, forKey: .workersMax) }
        try c.encode(stateDir, forKey: .stateDir)
        try c.encode(cacheDir, forKey: .cacheDir)
        try c.encode(controlSocket, forKey: .controlSocket)
        try c.encode(controlHttpListen, forKey: .controlHttpListen)
        try c.encode(controlBearerFile, forKey: .controlBearerFile)
        try c.encode(caFile, forKey: .caFile)
        if !dnsListen.isEmpty { try c.encode(dnsListen, forKey: .dnsListen) }
        try c.encode(autoDetectInterface, forKey: .autoDetectInterface)
        try c.encode(findProcess, forKey: .findProcess)
        try c.encode(Self.clampMaxEmittedOutbounds(maxEmittedOutbounds, platform: platform), forKey: .maxEmittedOutbounds)
        if !inbounds.isEmpty { try c.encode(inbounds, forKey: .inbounds) }
        try c.encode(desktop, forKey: .desktop)
    }

    /// Resolves canonical `inbounds[]` for Core composer (matching `src/provider/workspace_host.cpp`).
    public func canonicalInbounds() -> [AppleHostInboundConfig] {
        if !inbounds.isEmpty { return inbounds }
        if platform == .iOS {
            return [AppleHostInboundConfig(
                tag: "tun-in", type: "tun", enabled: true, deviceMode: "bridge",
                mtu: AppleTunnelProfile.maxSafeMtu, endpointIndependentNat: false
            )]
        }
        var out: [AppleHostInboundConfig] = []
        if desktop.enableMixed && !desktop.mixedListen.isEmpty {
            out.append(AppleHostInboundConfig(
                tag: "mixed-in", type: "mixed", enabled: true, listen: desktop.mixedListen,
                allowLan: desktop.allowLan, username: desktop.lanUsername, password: desktop.lanPassword
            ))
        }
        if desktop.enableHttp && !desktop.httpListen.isEmpty {
            out.append(AppleHostInboundConfig(
                tag: "http-in", type: "http", enabled: true, listen: desktop.httpListen,
                allowLan: desktop.allowLan, username: desktop.lanUsername, password: desktop.lanPassword
            ))
        }
        if desktop.enableSocks && !desktop.socksListen.isEmpty {
            out.append(AppleHostInboundConfig(
                tag: "socks-in", type: "socks5", enabled: true, listen: desktop.socksListen,
                allowLan: desktop.allowLan, username: desktop.lanUsername, password: desktop.lanPassword
            ))
        }
        if !desktop.enableSocks && !desktop.secondLocalListen.isEmpty {
            out.append(AppleHostInboundConfig(tag: "local-in-2", type: "mixed", enabled: true, listen: desktop.secondLocalListen))
        }
        if !desktop.lanListen.isEmpty {
            out.append(AppleHostInboundConfig(
                tag: "lan-in", type: "mixed", enabled: true, listen: desktop.lanListen,
                username: desktop.lanUsername, password: desktop.lanPassword
            ))
        }
        if desktop.enableTun {
            out.append(AppleHostInboundConfig(
                tag: "tun-in", type: "tun", enabled: true, interfaceName: desktop.tunInterfaceName,
                mtu: desktop.tunMtu, inet4Address: desktop.tunInet4, inet6Address: desktop.tunInet6,
                autoRoute: desktop.tunAutoRoute, strictRoute: desktop.tunStrictRoute,
                routeExcludePrivate: desktop.tunRouteExcludePrivate, routeExclude: desktop.tunRouteExclude
            ))
        }
        return out
    }

    public func encodeCoreCanonicalJSON(pretty: Bool = false) throws -> String {
        var copy = self
        copy.schemaVersion = Self.currentSchemaVersion
        copy.inbounds = canonicalInbounds()
        return try copy.encodeCanonicalJSON(pretty: pretty)
    }

    public func encodeCanonicalJSON(pretty: Bool = true) throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes] : [.sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(self)
        guard let text = String(data: data, encoding: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        return pretty ? text + "\n" : text
    }
}

public actor HostConfigStore {
    public static let hostKVKey = "host_config"
    public nonisolated let database: NexusClientDatabase
    private var loadTask: Task<AppleHostConfig, Error>?

    public init(rootDirectory: URL, database: NexusClientDatabase? = nil) {
        self.database = database ?? NexusClientDatabase(rootDirectory: rootDirectory)
    }

    public func loadOrInit(defaultPlatform: AppleHostPlatform = AppleStoragePaths.defaultPlatform()) async throws -> AppleHostConfig {
        if let inflight = loadTask { return try await inflight.value }
        let db = database
        let task = Task<AppleHostConfig, Error> {
            if let raw = try await db.getHostKV(Self.hostKVKey),
               let data = raw.data(using: .utf8) {
                return try JSONDecoder().decode(AppleHostConfig.self, from: data)
            }
            let initial = AppleHostConfig(platform: defaultPlatform)
            let json = try initial.encodeCanonicalJSON(pretty: false)
            let stored = try await db.setHostKVIfAbsent(Self.hostKVKey, value: json)
            guard let storedData = stored.data(using: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
            return try JSONDecoder().decode(AppleHostConfig.self, from: storedData)
        }
        loadTask = task
        defer { if loadTask == task { loadTask = nil } }
        return try await task.value
    }

    @discardableResult
    public func save(_ config: AppleHostConfig) async throws -> AppleHostConfig {
        loadTask = nil
        var persisted = config
        persisted.schemaVersion = AppleHostConfig.currentSchemaVersion
        let json = try persisted.encodeCanonicalJSON(pretty: false)
        try await database.setHostKV(Self.hostKVKey, value: json)
        return persisted
    }
}
