import Foundation

/// Protocol-specific & L3 endpoint parameters persisted inside `WorkspaceNodeConfig.extra`,
/// aligned 1:1 with `src/provider/workspace_types.cppm::WorkspaceNodeExtra` (Wave 4C v2 schema).
public struct WorkspaceNodeExtraConfig: Codable, Sendable, Equatable {
    // Hysteria2
    public var hy2Ports: String
    public var hy2HopIntervalMs: Int
    public var hy2UpMbps: Int
    public var hy2DownMbps: Int
    public var hy2SalamanderPassword: String
    // TUIC
    public var tuicCongestionControl: String
    public var tuicUdpOverStream: Bool
    // WireGuard L3 endpoint
    public var wgPeerPublicKey: String
    public var wgPresharedKey: String
    public var wgLocalAddresses: [String]
    public var wgReserved: String
    public var wgMtu: Int
    public var wgKeepaliveS: Int
    // MASQUE / MASQUE Client L3 endpoint
    public var masqueMode: String
    public var masqueAuthority: String
    public var masquePath: String
    public var masqueLocalAddresses: [String]
    public var masqueVersion: Int
    public var masqueDisableVersionFallback: Bool
    public var masqueAdvertiseRoutes: [String]
    public var masqueRemotePublicKey: String
    public var masqueMtu: Int
    // Naive / SSH
    public var naiveProtocol: String
    public var sshHostKeySha256: [String]
    // Snell v4 / v6
    public var snellVersion: Int
    public var snellMode: String
    public var snellObfs: String
    public var snellObfsHost: String
    public var snellObfsUri: String
    public var snellUserKey: String
    // ShadowTLS
    public var shadowtlsStrictTls13: Bool
    // Shared L3 endpoint options
    public var endpointSystem: Bool
    public var endpointInterfaceName: String
    public var endpointOnDemand: Bool
    public var l3UdpMapping: String
    public var l3IdleTimeoutS: Int
    // Tailscale L3 endpoint
    public var tsControlUrl: String
    public var tsAuthKey: String
    public var tsStateDir: String
    public var tsHostname: String
    public var tsEphemeral: Bool
    public var tsAcceptRoutes: Bool
    public var tsAdvertiseRoutes: [String]
    public var tsExitNode: String
    public var tsExitNodeAllowLan: Bool
    // OpenVPN Client L3 endpoint
    public var ovpnTransport: String
    public var ovpnCipher: String
    public var ovpnDataCiphers: [String]
    public var ovpnTlsAuthMode: String
    public var ovpnStaticKeyPem: String
    public var ovpnKeyDirection: Int?
    public var ovpnTlsAuthSha1: Bool
    public var ovpnMtu: Int
    public var ovpnMssFix: Int
    public var ovpnRouteNoPull: Bool
    public var ovpnRenegSec: Int
    public var ovpnKeepaliveS: Int
    public var ovpnKeepaliveTimeoutS: Int
    public var ovpnExplicitExitNotify: Int
    public var ovpnRemotes: [String]
    // OpenConnect L3 endpoint
    public var ocGroup: String
    public var ocCookie: String
    public var ocTokenMode: String
    public var ocTokenSecret: String
    public var ocDtls: Bool
    public var ocUserAgent: String
    public var ocMtu: Int

    /// Alias matching KDL `obfs-mode` for Snell v4 (`"none"` | `"http"` | `"tls"`).
    public var obfsMode: String {
        get { snellObfs }
        set { snellObfs = newValue }
    }

    enum CodingKeys: String, CodingKey {
        case hy2Ports = "hy2_ports"
        case hy2HopIntervalMs = "hy2_hop_interval_ms"
        case hy2UpMbps = "hy2_up_mbps"
        case hy2DownMbps = "hy2_down_mbps"
        case hy2SalamanderPassword = "hy2_salamander_password"
        case tuicCongestionControl = "tuic_congestion_control"
        case tuicUdpOverStream = "tuic_udp_over_stream"
        case wgPeerPublicKey = "wg_peer_public_key"
        case wgPresharedKey = "wg_preshared_key"
        case wgLocalAddresses = "wg_local_addresses"
        case wgReserved = "wg_reserved"
        case wgMtu = "wg_mtu"
        case wgKeepaliveS = "wg_keepalive_s"
        case masqueMode = "masque_mode"
        case masqueAuthority = "masque_authority"
        case masquePath = "masque_path"
        case masqueLocalAddresses = "masque_local_addresses"
        case masqueVersion = "masque_version"
        case masqueDisableVersionFallback = "masque_disable_version_fallback"
        case masqueAdvertiseRoutes = "masque_advertise_routes"
        case masqueRemotePublicKey = "masque_remote_public_key"
        case masqueMtu = "masque_mtu"
        case naiveProtocol = "naive_protocol"
        case sshHostKeySha256 = "ssh_host_key_sha256"
        case snellVersion = "snell_version"
        case snellMode = "snell_mode"
        case snellObfs = "snell_obfs"
        case snellObfsHost = "snell_obfs_host"
        case snellObfsUri = "snell_obfs_uri"
        case snellUserKey = "snell_userkey"
        case shadowtlsStrictTls13 = "shadowtls_strict_tls13"
        case endpointSystem = "endpoint_system"
        case endpointInterfaceName = "endpoint_interface_name"
        case endpointOnDemand = "endpoint_on_demand"
        case l3UdpMapping = "l3_udp_mapping"
        case l3IdleTimeoutS = "l3_idle_timeout_s"
        case tsControlUrl = "ts_control_url"
        case tsAuthKey = "ts_auth_key"
        case tsStateDir = "ts_state_dir"
        case tsHostname = "ts_hostname"
        case tsEphemeral = "ts_ephemeral"
        case tsAcceptRoutes = "ts_accept_routes"
        case tsAdvertiseRoutes = "ts_advertise_routes"
        case tsExitNode = "ts_exit_node"
        case tsExitNodeAllowLan = "ts_exit_node_allow_lan"
        case ovpnTransport = "ovpn_transport"
        case ovpnCipher = "ovpn_cipher"
        case ovpnDataCiphers = "ovpn_data_ciphers"
        case ovpnTlsAuthMode = "ovpn_tls_auth_mode"
        case ovpnStaticKeyPem = "ovpn_static_key_pem"
        case ovpnKeyDirection = "ovpn_key_direction"
        case ovpnTlsAuthSha1 = "ovpn_tls_auth_sha1"
        case ovpnMtu = "ovpn_mtu"
        case ovpnMssFix = "ovpn_mss_fix"
        case ovpnRouteNoPull = "ovpn_route_no_pull"
        case ovpnRenegSec = "ovpn_reneg_sec"
        case ovpnKeepaliveS = "ovpn_keepalive_s"
        case ovpnKeepaliveTimeoutS = "ovpn_keepalive_timeout_s"
        case ovpnExplicitExitNotify = "ovpn_explicit_exit_notify"
        case ovpnRemotes = "ovpn_remotes"
        case ocGroup = "oc_group"
        case ocCookie = "oc_cookie"
        case ocTokenMode = "oc_token_mode"
        case ocTokenSecret = "oc_token_secret"
        case ocDtls = "oc_dtls"
        case ocUserAgent = "oc_user_agent"
        case ocMtu = "oc_mtu"
    }

    public init(
        hy2Ports: String = "",
        hy2HopIntervalMs: Int = 0,
        hy2UpMbps: Int = 0,
        hy2DownMbps: Int = 0,
        hy2SalamanderPassword: String = "",
        tuicCongestionControl: String = "",
        tuicUdpOverStream: Bool = false,
        wgPeerPublicKey: String = "",
        wgPresharedKey: String = "",
        wgLocalAddresses: [String] = [],
        wgReserved: String = "",
        wgMtu: Int = 1420,
        wgKeepaliveS: Int = 0,
        masqueMode: String = "",
        masqueAuthority: String = "",
        masquePath: String = "",
        masqueLocalAddresses: [String] = [],
        masqueVersion: Int = 3,
        masqueDisableVersionFallback: Bool = false,
        masqueAdvertiseRoutes: [String] = [],
        masqueRemotePublicKey: String = "",
        masqueMtu: Int = 1280,
        naiveProtocol: String = "",
        snellVersion: Int = 6,
        snellMode: String = "",
        snellObfs: String = "",
        snellObfsHost: String = "",
        snellObfsUri: String = "",
        snellUserKey: String = "",
        sshHostKeySha256: [String] = [],
        shadowtlsStrictTls13: Bool = true,
        endpointSystem: Bool = false,
        endpointInterfaceName: String = "",
        endpointOnDemand: Bool = false,
        l3UdpMapping: String = "",
        l3IdleTimeoutS: Int = 120,
        tsControlUrl: String = "",
        tsAuthKey: String = "",
        tsStateDir: String = "",
        tsHostname: String = "",
        tsEphemeral: Bool = false,
        tsAcceptRoutes: Bool = false,
        tsAdvertiseRoutes: [String] = [],
        tsExitNode: String = "",
        tsExitNodeAllowLan: Bool = true,
        ovpnTransport: String = "udp",
        ovpnCipher: String = "aes-256-gcm",
        ovpnDataCiphers: [String] = [],
        ovpnTlsAuthMode: String = "",
        ovpnStaticKeyPem: String = "",
        ovpnKeyDirection: Int? = nil,
        ovpnTlsAuthSha1: Bool = false,
        ovpnMtu: Int = 1400,
        ovpnMssFix: Int = 0,
        ovpnRouteNoPull: Bool = false,
        ovpnRenegSec: Int = 3600,
        ovpnKeepaliveS: Int = 10,
        ovpnKeepaliveTimeoutS: Int = 60,
        ovpnExplicitExitNotify: Int = 0,
        ovpnRemotes: [String] = [],
        ocGroup: String = "",
        ocCookie: String = "",
        ocTokenMode: String = "",
        ocTokenSecret: String = "",
        ocDtls: Bool = true,
        ocUserAgent: String = "",
        ocMtu: Int = 1400
    ) {
        self.hy2Ports = hy2Ports
        self.hy2HopIntervalMs = hy2HopIntervalMs
        self.hy2UpMbps = hy2UpMbps
        self.hy2DownMbps = hy2DownMbps
        self.hy2SalamanderPassword = hy2SalamanderPassword
        self.tuicCongestionControl = tuicCongestionControl
        self.tuicUdpOverStream = tuicUdpOverStream
        self.wgPeerPublicKey = wgPeerPublicKey
        self.wgPresharedKey = wgPresharedKey
        self.wgLocalAddresses = wgLocalAddresses
        self.wgReserved = wgReserved
        self.wgMtu = wgMtu
        self.wgKeepaliveS = wgKeepaliveS
        self.masqueMode = masqueMode
        self.masqueAuthority = masqueAuthority
        self.masquePath = masquePath
        self.masqueLocalAddresses = masqueLocalAddresses
        self.masqueVersion = masqueVersion
        self.masqueDisableVersionFallback = masqueDisableVersionFallback
        self.masqueAdvertiseRoutes = masqueAdvertiseRoutes
        self.masqueRemotePublicKey = masqueRemotePublicKey
        self.masqueMtu = masqueMtu
        self.naiveProtocol = naiveProtocol
        self.snellVersion = snellVersion
        self.snellMode = snellMode
        self.snellObfs = snellObfs
        self.snellObfsHost = snellObfsHost
        self.snellObfsUri = snellObfsUri
        self.snellUserKey = snellUserKey
        self.sshHostKeySha256 = sshHostKeySha256
        self.shadowtlsStrictTls13 = shadowtlsStrictTls13
        self.endpointSystem = endpointSystem
        self.endpointInterfaceName = endpointInterfaceName
        self.endpointOnDemand = endpointOnDemand
        self.l3UdpMapping = l3UdpMapping
        self.l3IdleTimeoutS = l3IdleTimeoutS
        self.tsControlUrl = tsControlUrl
        self.tsAuthKey = tsAuthKey
        self.tsStateDir = tsStateDir
        self.tsHostname = tsHostname
        self.tsEphemeral = tsEphemeral
        self.tsAcceptRoutes = tsAcceptRoutes
        self.tsAdvertiseRoutes = tsAdvertiseRoutes
        self.tsExitNode = tsExitNode
        self.tsExitNodeAllowLan = tsExitNodeAllowLan
        self.ovpnTransport = ovpnTransport
        self.ovpnCipher = ovpnCipher
        self.ovpnDataCiphers = ovpnDataCiphers
        self.ovpnTlsAuthMode = ovpnTlsAuthMode
        self.ovpnStaticKeyPem = ovpnStaticKeyPem
        self.ovpnKeyDirection = ovpnKeyDirection
        self.ovpnTlsAuthSha1 = ovpnTlsAuthSha1
        self.ovpnMtu = ovpnMtu
        self.ovpnMssFix = ovpnMssFix
        self.ovpnRouteNoPull = ovpnRouteNoPull
        self.ovpnRenegSec = ovpnRenegSec
        self.ovpnKeepaliveS = ovpnKeepaliveS
        self.ovpnKeepaliveTimeoutS = ovpnKeepaliveTimeoutS
        self.ovpnExplicitExitNotify = ovpnExplicitExitNotify
        self.ovpnRemotes = ovpnRemotes
        self.ocGroup = ocGroup
        self.ocCookie = ocCookie
        self.ocTokenMode = ocTokenMode
        self.ocTokenSecret = ocTokenSecret
        self.ocDtls = ocDtls
        self.ocUserAgent = ocUserAgent
        self.ocMtu = ocMtu
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.hy2Ports = try c.decodeIfPresent(String.self, forKey: .hy2Ports) ?? ""
        self.hy2HopIntervalMs = try c.decodeIfPresent(Int.self, forKey: .hy2HopIntervalMs) ?? 0
        self.hy2UpMbps = try c.decodeIfPresent(Int.self, forKey: .hy2UpMbps) ?? 0
        self.hy2DownMbps = try c.decodeIfPresent(Int.self, forKey: .hy2DownMbps) ?? 0
        self.hy2SalamanderPassword = try c.decodeIfPresent(String.self, forKey: .hy2SalamanderPassword) ?? ""
        self.tuicCongestionControl = try c.decodeIfPresent(String.self, forKey: .tuicCongestionControl) ?? ""
        self.tuicUdpOverStream = try c.decodeIfPresent(Bool.self, forKey: .tuicUdpOverStream) ?? false
        self.wgPeerPublicKey = try c.decodeIfPresent(String.self, forKey: .wgPeerPublicKey) ?? ""
        self.wgPresharedKey = try c.decodeIfPresent(String.self, forKey: .wgPresharedKey) ?? ""
        self.wgLocalAddresses = try c.decodeIfPresent([String].self, forKey: .wgLocalAddresses) ?? []
        self.wgReserved = try c.decodeIfPresent(String.self, forKey: .wgReserved) ?? ""
        self.wgMtu = try c.decodeIfPresent(Int.self, forKey: .wgMtu) ?? 1420
        self.wgKeepaliveS = try c.decodeIfPresent(Int.self, forKey: .wgKeepaliveS) ?? 0
        self.masqueMode = try c.decodeIfPresent(String.self, forKey: .masqueMode) ?? ""
        self.masqueAuthority = try c.decodeIfPresent(String.self, forKey: .masqueAuthority) ?? ""
        self.masquePath = try c.decodeIfPresent(String.self, forKey: .masquePath) ?? ""
        self.masqueLocalAddresses = try c.decodeIfPresent([String].self, forKey: .masqueLocalAddresses) ?? []
        self.masqueVersion = try c.decodeIfPresent(Int.self, forKey: .masqueVersion) ?? 3
        self.masqueDisableVersionFallback = try c.decodeIfPresent(Bool.self, forKey: .masqueDisableVersionFallback) ?? false
        self.masqueAdvertiseRoutes = try c.decodeIfPresent([String].self, forKey: .masqueAdvertiseRoutes) ?? []
        self.masqueRemotePublicKey = try c.decodeIfPresent(String.self, forKey: .masqueRemotePublicKey) ?? ""
        self.masqueMtu = try c.decodeIfPresent(Int.self, forKey: .masqueMtu) ?? 1280
        self.naiveProtocol = try c.decodeIfPresent(String.self, forKey: .naiveProtocol) ?? ""
        self.snellVersion = try c.decodeIfPresent(Int.self, forKey: .snellVersion) ?? 6
        self.snellMode = try c.decodeIfPresent(String.self, forKey: .snellMode) ?? ""
        self.snellObfs = try c.decodeIfPresent(String.self, forKey: .snellObfs) ?? ""
        self.snellObfsHost = try c.decodeIfPresent(String.self, forKey: .snellObfsHost) ?? ""
        self.snellObfsUri = try c.decodeIfPresent(String.self, forKey: .snellObfsUri) ?? ""
        self.snellUserKey = try c.decodeIfPresent(String.self, forKey: .snellUserKey) ?? ""
        self.sshHostKeySha256 = try c.decodeIfPresent([String].self, forKey: .sshHostKeySha256) ?? []
        self.shadowtlsStrictTls13 = try c.decodeIfPresent(Bool.self, forKey: .shadowtlsStrictTls13) ?? true
        self.endpointSystem = try c.decodeIfPresent(Bool.self, forKey: .endpointSystem) ?? false
        self.endpointInterfaceName = try c.decodeIfPresent(String.self, forKey: .endpointInterfaceName) ?? ""
        self.endpointOnDemand = try c.decodeIfPresent(Bool.self, forKey: .endpointOnDemand) ?? false
        self.l3UdpMapping = try c.decodeIfPresent(String.self, forKey: .l3UdpMapping) ?? ""
        self.l3IdleTimeoutS = try c.decodeIfPresent(Int.self, forKey: .l3IdleTimeoutS) ?? 120
        self.tsControlUrl = try c.decodeIfPresent(String.self, forKey: .tsControlUrl) ?? ""
        self.tsAuthKey = try c.decodeIfPresent(String.self, forKey: .tsAuthKey) ?? ""
        self.tsStateDir = try c.decodeIfPresent(String.self, forKey: .tsStateDir) ?? ""
        self.tsHostname = try c.decodeIfPresent(String.self, forKey: .tsHostname) ?? ""
        self.tsEphemeral = try c.decodeIfPresent(Bool.self, forKey: .tsEphemeral) ?? false
        self.tsAcceptRoutes = try c.decodeIfPresent(Bool.self, forKey: .tsAcceptRoutes) ?? false
        self.tsAdvertiseRoutes = try c.decodeIfPresent([String].self, forKey: .tsAdvertiseRoutes) ?? []
        self.tsExitNode = try c.decodeIfPresent(String.self, forKey: .tsExitNode) ?? ""
        self.tsExitNodeAllowLan = try c.decodeIfPresent(Bool.self, forKey: .tsExitNodeAllowLan) ?? true
        self.ovpnTransport = try c.decodeIfPresent(String.self, forKey: .ovpnTransport) ?? "udp"
        self.ovpnCipher = try c.decodeIfPresent(String.self, forKey: .ovpnCipher) ?? "aes-256-gcm"
        self.ovpnDataCiphers = try c.decodeIfPresent([String].self, forKey: .ovpnDataCiphers) ?? []
        self.ovpnTlsAuthMode = try c.decodeIfPresent(String.self, forKey: .ovpnTlsAuthMode) ?? ""
        self.ovpnStaticKeyPem = try c.decodeIfPresent(String.self, forKey: .ovpnStaticKeyPem) ?? ""
        self.ovpnKeyDirection = try c.decodeIfPresent(Int.self, forKey: .ovpnKeyDirection)
        self.ovpnTlsAuthSha1 = try c.decodeIfPresent(Bool.self, forKey: .ovpnTlsAuthSha1) ?? false
        self.ovpnMtu = try c.decodeIfPresent(Int.self, forKey: .ovpnMtu) ?? 1400
        self.ovpnMssFix = try c.decodeIfPresent(Int.self, forKey: .ovpnMssFix) ?? 0
        self.ovpnRouteNoPull = try c.decodeIfPresent(Bool.self, forKey: .ovpnRouteNoPull) ?? false
        self.ovpnRenegSec = try c.decodeIfPresent(Int.self, forKey: .ovpnRenegSec) ?? 3600
        self.ovpnKeepaliveS = try c.decodeIfPresent(Int.self, forKey: .ovpnKeepaliveS) ?? 10
        self.ovpnKeepaliveTimeoutS = try c.decodeIfPresent(Int.self, forKey: .ovpnKeepaliveTimeoutS) ?? 60
        self.ovpnExplicitExitNotify = try c.decodeIfPresent(Int.self, forKey: .ovpnExplicitExitNotify) ?? 0
        self.ovpnRemotes = try c.decodeIfPresent([String].self, forKey: .ovpnRemotes) ?? []
        self.ocGroup = try c.decodeIfPresent(String.self, forKey: .ocGroup) ?? ""
        self.ocCookie = try c.decodeIfPresent(String.self, forKey: .ocCookie) ?? ""
        self.ocTokenMode = try c.decodeIfPresent(String.self, forKey: .ocTokenMode) ?? ""
        self.ocTokenSecret = try c.decodeIfPresent(String.self, forKey: .ocTokenSecret) ?? ""
        self.ocDtls = try c.decodeIfPresent(Bool.self, forKey: .ocDtls) ?? true
        self.ocUserAgent = try c.decodeIfPresent(String.self, forKey: .ocUserAgent) ?? ""
        self.ocMtu = try c.decodeIfPresent(Int.self, forKey: .ocMtu) ?? 1400
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if !hy2Ports.isEmpty { try c.encode(hy2Ports, forKey: .hy2Ports) }
        if hy2HopIntervalMs != 0 { try c.encode(hy2HopIntervalMs, forKey: .hy2HopIntervalMs) }
        if hy2UpMbps != 0 { try c.encode(hy2UpMbps, forKey: .hy2UpMbps) }
        if hy2DownMbps != 0 { try c.encode(hy2DownMbps, forKey: .hy2DownMbps) }
        if !hy2SalamanderPassword.isEmpty { try c.encode(hy2SalamanderPassword, forKey: .hy2SalamanderPassword) }
        if !tuicCongestionControl.isEmpty { try c.encode(tuicCongestionControl, forKey: .tuicCongestionControl) }
        if tuicUdpOverStream { try c.encode(tuicUdpOverStream, forKey: .tuicUdpOverStream) }
        if !wgPeerPublicKey.isEmpty { try c.encode(wgPeerPublicKey, forKey: .wgPeerPublicKey) }
        if !wgPresharedKey.isEmpty { try c.encode(wgPresharedKey, forKey: .wgPresharedKey) }
        if !wgLocalAddresses.isEmpty { try c.encode(wgLocalAddresses, forKey: .wgLocalAddresses) }
        if !wgReserved.isEmpty { try c.encode(wgReserved, forKey: .wgReserved) }
        if wgMtu != 1420 { try c.encode(wgMtu, forKey: .wgMtu) }
        if wgKeepaliveS != 0 { try c.encode(wgKeepaliveS, forKey: .wgKeepaliveS) }
        if !masqueMode.isEmpty { try c.encode(masqueMode, forKey: .masqueMode) }
        if !masqueAuthority.isEmpty { try c.encode(masqueAuthority, forKey: .masqueAuthority) }
        if !masquePath.isEmpty { try c.encode(masquePath, forKey: .masquePath) }
        if !masqueLocalAddresses.isEmpty { try c.encode(masqueLocalAddresses, forKey: .masqueLocalAddresses) }
        if masqueVersion != 3 { try c.encode(masqueVersion, forKey: .masqueVersion) }
        if masqueDisableVersionFallback { try c.encode(masqueDisableVersionFallback, forKey: .masqueDisableVersionFallback) }
        if !masqueAdvertiseRoutes.isEmpty { try c.encode(masqueAdvertiseRoutes, forKey: .masqueAdvertiseRoutes) }
        if !masqueRemotePublicKey.isEmpty { try c.encode(masqueRemotePublicKey, forKey: .masqueRemotePublicKey) }
        if masqueMtu != 1280 { try c.encode(masqueMtu, forKey: .masqueMtu) }
        if !naiveProtocol.isEmpty { try c.encode(naiveProtocol, forKey: .naiveProtocol) }
        if !sshHostKeySha256.isEmpty { try c.encode(sshHostKeySha256, forKey: .sshHostKeySha256) }
        if snellVersion != 6 { try c.encode(snellVersion, forKey: .snellVersion) }
        if !snellMode.isEmpty { try c.encode(snellMode, forKey: .snellMode) }
        if !snellObfs.isEmpty { try c.encode(snellObfs, forKey: .snellObfs) }
        if !snellObfsHost.isEmpty { try c.encode(snellObfsHost, forKey: .snellObfsHost) }
        if !snellObfsUri.isEmpty { try c.encode(snellObfsUri, forKey: .snellObfsUri) }
        if !snellUserKey.isEmpty { try c.encode(snellUserKey, forKey: .snellUserKey) }
        if !shadowtlsStrictTls13 { try c.encode(shadowtlsStrictTls13, forKey: .shadowtlsStrictTls13) }
        if endpointSystem { try c.encode(endpointSystem, forKey: .endpointSystem) }
        if !endpointInterfaceName.isEmpty { try c.encode(endpointInterfaceName, forKey: .endpointInterfaceName) }
        if endpointOnDemand { try c.encode(endpointOnDemand, forKey: .endpointOnDemand) }
        if !l3UdpMapping.isEmpty { try c.encode(l3UdpMapping, forKey: .l3UdpMapping) }
        if l3IdleTimeoutS != 120 { try c.encode(l3IdleTimeoutS, forKey: .l3IdleTimeoutS) }
        if !tsControlUrl.isEmpty { try c.encode(tsControlUrl, forKey: .tsControlUrl) }
        if !tsAuthKey.isEmpty { try c.encode(tsAuthKey, forKey: .tsAuthKey) }
        if !tsStateDir.isEmpty { try c.encode(tsStateDir, forKey: .tsStateDir) }
        if !tsHostname.isEmpty { try c.encode(tsHostname, forKey: .tsHostname) }
        if tsEphemeral { try c.encode(tsEphemeral, forKey: .tsEphemeral) }
        if tsAcceptRoutes { try c.encode(tsAcceptRoutes, forKey: .tsAcceptRoutes) }
        if !tsAdvertiseRoutes.isEmpty { try c.encode(tsAdvertiseRoutes, forKey: .tsAdvertiseRoutes) }
        if !tsExitNode.isEmpty { try c.encode(tsExitNode, forKey: .tsExitNode) }
        if !tsExitNodeAllowLan { try c.encode(tsExitNodeAllowLan, forKey: .tsExitNodeAllowLan) }
        if !ovpnTransport.isEmpty && ovpnTransport != "udp" { try c.encode(ovpnTransport, forKey: .ovpnTransport) }
        if !ovpnCipher.isEmpty && ovpnCipher != "aes-256-gcm" { try c.encode(ovpnCipher, forKey: .ovpnCipher) }
        if !ovpnDataCiphers.isEmpty { try c.encode(ovpnDataCiphers, forKey: .ovpnDataCiphers) }
        if !ovpnTlsAuthMode.isEmpty { try c.encode(ovpnTlsAuthMode, forKey: .ovpnTlsAuthMode) }
        if !ovpnStaticKeyPem.isEmpty { try c.encode(ovpnStaticKeyPem, forKey: .ovpnStaticKeyPem) }
        if let ovpnKeyDirection { try c.encode(ovpnKeyDirection, forKey: .ovpnKeyDirection) }
        if ovpnTlsAuthSha1 { try c.encode(ovpnTlsAuthSha1, forKey: .ovpnTlsAuthSha1) }
        if ovpnMtu != 1400 { try c.encode(ovpnMtu, forKey: .ovpnMtu) }
        if ovpnMssFix != 0 { try c.encode(ovpnMssFix, forKey: .ovpnMssFix) }
        if ovpnRouteNoPull { try c.encode(ovpnRouteNoPull, forKey: .ovpnRouteNoPull) }
        if ovpnRenegSec != 3600 { try c.encode(ovpnRenegSec, forKey: .ovpnRenegSec) }
        if ovpnKeepaliveS != 10 { try c.encode(ovpnKeepaliveS, forKey: .ovpnKeepaliveS) }
        if ovpnKeepaliveTimeoutS != 60 { try c.encode(ovpnKeepaliveTimeoutS, forKey: .ovpnKeepaliveTimeoutS) }
        if ovpnExplicitExitNotify != 0 { try c.encode(ovpnExplicitExitNotify, forKey: .ovpnExplicitExitNotify) }
        if !ovpnRemotes.isEmpty { try c.encode(ovpnRemotes, forKey: .ovpnRemotes) }
        if !ocGroup.isEmpty { try c.encode(ocGroup, forKey: .ocGroup) }
        if !ocCookie.isEmpty { try c.encode(ocCookie, forKey: .ocCookie) }
        if !ocTokenMode.isEmpty { try c.encode(ocTokenMode, forKey: .ocTokenMode) }
        if !ocTokenSecret.isEmpty { try c.encode(ocTokenSecret, forKey: .ocTokenSecret) }
        if !ocDtls { try c.encode(ocDtls, forKey: .ocDtls) }
        if !ocUserAgent.isEmpty { try c.encode(ocUserAgent, forKey: .ocUserAgent) }
        if ocMtu != 1400 { try c.encode(ocMtu, forKey: .ocMtu) }
    }
}
