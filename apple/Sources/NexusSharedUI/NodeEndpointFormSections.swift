#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge
#if canImport(UniformTypeIdentifiers)
import UniformTypeIdentifiers
#endif

/// Protocol-specific credential & parameter sections rendered inside `NodeEndpointEditorSheet`.
internal struct NodeEndpointProtocolFieldsSection: View {
    @Binding var draft: NodeEndpointDraft

    var body: some View {
        Section("\(draft.proto.displayTitle) 参数") {
            switch draft.proto {
            case .vless:
                SecureField("UUID", text: $draft.password)
                Picker("Flow", selection: $draft.flow) {
                    Text("无").tag("")
                    Text("xtls-rprx-vision").tag("xtls-rprx-vision")
                }
                Picker("UDP 封装", selection: $draft.packetEncoding) {
                    Text("默认").tag("")
                    Text("xudp").tag("xudp")
                    Text("packetaddr").tag("packetaddr")
                    Text("fixed").tag("fixed")
                }
            case .trojan, .anytls:
                SecureField("密码", text: $draft.password)
            case .shadowsocks:
                Picker("加密算法", selection: $draft.method) {
                    ForEach(WorkspaceNodeProtocol.supportedSs2022Methods, id: \.self) { m in
                        Text(m).tag(m)
                    }
                }
                SecureField("密钥", text: $draft.password)
                Picker("UDP 模式", selection: $draft.packetEncoding) {
                    Text("默认").tag("")
                    Text("UDP-over-TCP v2").tag("uot")
                    Text("Native UDP").tag("native")
                }
            case .hysteria2:
                SecureField("密码", text: $draft.password)
                TextField("端口跳跃", text: $draft.extra.hy2Ports)
                SecureField("混淆密码", text: $draft.extra.hy2SalamanderPassword)
            case .tuic:
                TextField("UUID", text: $draft.username)
                SecureField("密码", text: $draft.password)
                Picker("拥塞控制", selection: $draft.extra.tuicCongestionControl) {
                    Text("BBR").tag("bbr")
                    Text("Cubic").tag("cubic")
                    Text("Reno").tag("reno")
                }
                Toggle("UDP over Stream", isOn: $draft.extra.tuicUdpOverStream)
            case .naive:
                Picker("承载协议", selection: $draft.extra.naiveProtocol) {
                    Text("HTTP/2").tag("h2")
                    Text("HTTP/3").tag("h3")
                }
                .pickerStyle(.segmented)
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
            case .snell:
                Picker("版本", selection: Binding(
                    get: { draft.extra.snellVersion == 4 ? 4 : 6 },
                    set: { nextVer in
                        draft.extra.snellVersion = nextVer
                        if nextVer == 6 {
                            draft.extra.snellObfs = ""
                            draft.extra.snellObfsHost = ""
                            draft.extra.snellObfsUri = ""
                            if draft.extra.snellMode.isEmpty { draft.extra.snellMode = "default" }
                        } else {
                            draft.extra.snellMode = "default"
                            draft.extra.snellUserKey = ""
                        }
                    }
                )) {
                    Text("Snell v6").tag(6)
                    Text("Snell v4").tag(4)
                }
                .pickerStyle(.segmented)
                SecureField("PSK", text: $draft.password)
                if draft.extra.snellVersion == 6 {
                    Picker("传输模式", selection: $draft.extra.snellMode) {
                        Text("默认").tag("default")
                        Text("无塑形").tag("unshaped")
                        Text("原始").tag("unsafe-raw")
                    }
                    SecureField("用户密钥", text: $draft.extra.snellUserKey)
                } else {
                    Picker("混淆模式", selection: $draft.extra.snellObfs) {
                        Text("无").tag("")
                        Text("HTTP").tag("http")
                        Text("TLS").tag("tls")
                    }
                    if draft.extra.snellObfs == "http" || draft.extra.snellObfs == "tls" {
                        TextField("混淆域名", text: $draft.extra.snellObfsHost)
                    }
                    if draft.extra.snellObfs == "http" {
                        TextField("混淆路径", text: $draft.extra.snellObfsUri)
                    }
                }
            case .shadowtls:
                SecureField("密码", text: $draft.password)
                Toggle("严格 TLS 1.3", isOn: $draft.extra.shadowtlsStrictTls13)
            case .ssh:
                TextField("用户名", text: $draft.username)
                SecureField("密码 / 私钥", text: $draft.password)
                TextField("主机指纹 (SHA-256)", text: $draft.sshHostKeysText)
                TextField("加密算法", text: $draft.method)
            case .socks5, .http:
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
            case .tor:
                EmptyView()
            case .wireguard:
                SecureField("私钥", text: $draft.password)
                TextField("对端公钥", text: $draft.extra.wgPeerPublicKey)
                SecureField("预共享密钥", text: $draft.extra.wgPresharedKey)
                TextField("本地地址 (CIDR)", text: $draft.wgLocalAddressesText)
                TextField("保留字节", text: $draft.extra.wgReserved)
            case .tailscale:
                TextField("服务器 URL", text: $draft.extra.tsControlUrl)
                SecureField("授权密钥", text: $draft.extra.tsAuthKey)
                TextField("主机名", text: $draft.extra.tsHostname)
                TextField("出口节点", text: $draft.extra.tsExitNode)
                TextField("通告子网 (CIDR)", text: $draft.tsAdvertiseRoutesText)
                Toggle("临时节点", isOn: $draft.extra.tsEphemeral)
                Toggle("接受子网路由", isOn: $draft.extra.tsAcceptRoutes)
                Toggle("允许局域网访问", isOn: $draft.extra.tsExitNodeAllowLan)
            case .openvpnClient:
                Picker("传输协议", selection: $draft.extra.ovpnTransport) {
                    Text("UDP").tag("udp")
                    Text("TCP").tag("tcp")
                }
                .pickerStyle(.segmented)
                Picker("AEAD 算法", selection: $draft.extra.ovpnCipher) {
                    Text("aes-256-gcm").tag("aes-256-gcm")
                    Text("aes-128-gcm").tag("aes-128-gcm")
                    Text("chacha20-poly1305").tag("chacha20-poly1305")
                }
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
                Picker("控制通道认证", selection: $draft.extra.ovpnTlsAuthMode) {
                    Text("无").tag("")
                    Text("tls-crypt").tag("tls-crypt")
                    Text("tls-crypt-v2").tag("tls-crypt-v2")
                    Text("tls-auth").tag("tls-auth")
                }
                if !draft.extra.ovpnTlsAuthMode.isEmpty && draft.extra.ovpnTlsAuthMode != "none" {
                    TextField("静态密钥", text: $draft.extra.ovpnStaticKeyPem, axis: .vertical)
                        .lineLimit(2...4)
                }
                Toggle("忽略服务端推送路由", isOn: $draft.extra.ovpnRouteNoPull)
            case .openconnect:
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
                TextField("用户组", text: $draft.extra.ocGroup)
                SecureField("会话 Cookie", text: $draft.extra.ocCookie)
                Picker("动态口令", selection: $draft.extra.ocTokenMode) {
                    Text("无").tag("")
                    Text("TOTP").tag("totp")
                    Text("HOTP").tag("hotp")
                }
                if draft.extra.ocTokenMode == "totp" || draft.extra.ocTokenMode == "hotp" {
                    SecureField("动态口令密钥", text: $draft.extra.ocTokenSecret)
                }
                Toggle("启用 DTLS", isOn: $draft.extra.ocDtls)
                TextField("User-Agent", text: $draft.extra.ocUserAgent)
            case .masqueClient:
                TextField("Authority", text: $draft.extra.masqueAuthority)
                Picker("协议版本", selection: $draft.extra.masqueVersion) {
                    Text("HTTP/3").tag(3)
                    Text("HTTP/2").tag(2)
                    Text("HTTP/1.1").tag(1)
                }
                .pickerStyle(.segmented)
                Toggle("禁止版本回退", isOn: $draft.extra.masqueDisableVersionFallback)
                TextField("连接路径", text: $draft.extra.masquePath)
                TextField("用户名", text: $draft.username)
                SecureField("令牌 / 密码", text: $draft.password)
                TextField("本地地址 (CIDR)", text: $draft.masqueLocalAddressesText)
                TextField("通告路由 (CIDR)", text: $draft.masqueAdvertiseRoutesText)
                TextField("远端公钥", text: $draft.extra.masqueRemotePublicKey)
            }
        }
    }
}

internal struct NodeEndpointTlsSection: View {
    @Binding var draft: NodeEndpointDraft

    var body: some View {
        Section("TLS / 证书") {
            if draft.proto == .http || draft.proto == .vless {
                Toggle("启用 TLS", isOn: $draft.tls.enabled)
            }
            if draft.tls.enabled || (draft.proto != .http && draft.proto != .vless) {
                TextField("SNI", text: $draft.tls.sni)
                TextField("TLS 指纹", text: $draft.tls.fingerprint)
                TextField("ALPN", text: $draft.alpnText)
                TextField("证书 SHA-256", text: $draft.certPinsText)
                if draft.proto == .vless {
                    TextField("REALITY 公钥", text: $draft.tls.realityPublicKey)
                    if !draft.tls.realityPublicKey.isEmpty {
                        TextField("REALITY Short ID", text: $draft.tls.realityShortId)
                    }
                }
                if draft.proto == .openvpnClient || draft.proto == .openconnect {
                    TextField("CA 证书", text: $draft.tls.caPem, axis: .vertical)
                        .lineLimit(2...4)
                    TextField("客户端证书", text: $draft.tls.clientCertPem, axis: .vertical)
                        .lineLimit(2...4)
                    TextField("客户端私钥", text: $draft.tls.clientKeyPem, axis: .vertical)
                        .lineLimit(2...4)
                }
                Toggle("TLS 分片", isOn: $draft.tls.fragment)
            }
        }
    }
}

internal struct NodeEndpointTransportSection: View {
    @Binding var draft: NodeEndpointDraft

    var body: some View {
        Section("传输层") {
            Picker("传输协议", selection: $draft.transport.type) {
                Text("直连 TCP").tag("")
                Text("WebSocket").tag("websocket")
                Text("HTTPUpgrade").tag("httpupgrade")
                Text("gRPC").tag("grpc")
                if draft.proto == .vless {
                    Text("XHTTP").tag("xhttp")
                }
            }
            if !draft.transport.type.isEmpty {
                if draft.transport.type == "grpc" {
                    TextField("Service Name", text: $draft.transport.serviceName)
                    TextField("Authority", text: $draft.transport.authority)
                } else {
                    TextField("Host", text: $draft.transport.host)
                    TextField("Path", text: $draft.transport.path)
                }
            }
        }
    }
}

internal struct NodeEndpointMultiplexSection: View {
    @Binding var draft: NodeEndpointDraft

    var body: some View {
        Section("多路复用") {
            Toggle("启用多路复用", isOn: $draft.multiplex.enabled)
            if draft.multiplex.enabled {
                Picker("协议", selection: $draft.multiplex.protocolName) {
                    Text("smux-v2").tag("smux-v2")
                    Text("h2mux").tag("h2mux")
                }
                .pickerStyle(.segmented)
                Toggle("填充混淆", isOn: $draft.multiplex.padding)
            }
        }
    }
}

internal struct NodeEndpointL3OptionsSection: View {
    @Binding var draft: NodeEndpointDraft

    var body: some View {
        Section("协议选项") {
            if draft.proto != .tailscale {
                TextField("MTU", text: $draft.mtuText)
            }
            Picker("UDP NAT 映射", selection: $draft.extra.l3UdpMapping) {
                Text("默认").tag("")
                Text("独立映射").tag("endpoint-independent")
                Text("地址相关").tag("address-dependent")
                Text("地址和端口相关").tag("address-port-dependent")
            }
            Toggle("系统 TUN 接口", isOn: $draft.extra.endpointSystem)
            if draft.extra.endpointSystem {
                TextField("接口名称", text: $draft.extra.endpointInterfaceName)
            }
            Toggle("按需连接", isOn: $draft.extra.endpointOnDemand)
        }
    }
}

/// Cross-platform `.ovpn` text & file import modal (macOS 14 + iOS 17, zero AppKit leaks).
public struct OvpnImportSheet: View {
    public let onImport: (String, String?) -> Void
    public let onCancel: () -> Void

    @State private var nameInput: String = ""
    @State private var rawText: String = ""
    @State private var showFileImporter: Bool = false
    @State private var isReadingFile: Bool = false
    @State private var fileReadGeneration: UInt64 = 0
    @State private var fileReadTask: Task<Void, Never>?
    @State private var fileReadError: String?
    @Environment(\.nexusTheme) private var theme

    public init(
        onImport: @escaping (String, String?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.onImport = onImport
        self.onCancel = onCancel
    }

    #if canImport(UniformTypeIdentifiers)
    private static var allowedOvpnTypes: [UTType] {
        var types: [UTType] = [.plainText, .data]
        if let ovpn = UTType(filenameExtension: "ovpn") {
            types.insert(ovpn, at: 0)
        }
        return types
    }
    #endif

    private var previewResult: Result<OvpnImportResult, Error>? {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return Result {
            try OvpnImportParser.parse(trimmed, suggestedName: nameInput.isEmpty ? nil : nameInput)
        }
    }

    private var canImport: Bool {
        if case .success = previewResult { return true }
        return false
    }

    public var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    TextField("节点名称", text: $nameInput)
                        .textFieldStyle(.roundedBorder)
                    #if canImport(UniformTypeIdentifiers)
                    Button {
                        showFileImporter = true
                    } label: {
                        Label(isReadingFile ? "读取中…" : "选择 .ovpn 文件", systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isReadingFile)
                    #endif
                }

                Text("OpenVPN (.ovpn) 配置")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                TextEditor(text: $rawText)
                    .font(.caption.monospaced())
                    .frame(minHeight: 180)
                    .padding(6)
                    .background(theme.wellSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(theme.hairlineBorder, lineWidth: 1)
                    )

                if let fileReadError {
                    Label(fileReadError, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(theme.danger)
                }

                if let previewResult {
                    switch previewResult {
                    case .success(let res):
                        let ob = res.outbound
                        VStack(alignment: .leading, spacing: 3) {
                            Label(
                                "\(ob.node.server):\(ob.node.port) · \(ob.node.extra.ovpnTransport.uppercased()) · \(ob.node.extra.ovpnCipher)",
                                systemImage: "checkmark.circle.fill"
                            )
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(theme.signalEmerald)
                            if res.hasInlineCa || res.hasInlineClientCert || res.tlsAuthMode != "none" {
                                Text("内联凭据：\(res.hasInlineCa ? "CA " : "")\(res.hasInlineClientCert ? "mTLS " : "")\(res.tlsAuthMode != "none" ? res.tlsAuthMode : "")")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    case .failure(let err):
                        Label(err.localizedDescription, systemImage: "xmark.octagon.fill")
                            .font(.caption)
                            .foregroundStyle(theme.danger)
                    }
                }
            }
            .padding()
            .navigationTitle("导入 .ovpn")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        fileReadGeneration &+= 1
                        fileReadTask?.cancel()
                        fileReadTask = nil
                        isReadingFile = false
                        onCancel()
                    }
                    .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        onImport(rawText, nameInput.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canImport || isReadingFile)
                }
            }
            .onDisappear {
                fileReadTask?.cancel()
                fileReadTask = nil
            }
            #if canImport(UniformTypeIdentifiers)
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: Self.allowedOvpnTypes
            ) { result in
                handlePickedFile(result)
            }
            #endif
        }
        #if os(macOS)
        .frame(minWidth: 500, minHeight: 380)
        #endif
    }

    @MainActor
    private func handlePickedFile(_ result: Result<URL, Error>) {
        fileReadTask?.cancel()
        fileReadTask = nil
        fileReadError = nil
        fileReadGeneration &+= 1
        let gen = fileReadGeneration
        switch result {
        case .success(let url):
            isReadingFile = true
            let suggestedFromURL = url.deletingPathExtension().lastPathComponent
            fileReadTask = Task { @MainActor in
                do {
                    let reader = Task.detached(priority: .userInitiated) {
                        try OvpnImportParser.readBoundedFile(at: url, maxBytes: OvpnImportParser.maxInputBytes)
                    }
                    let content = try await withTaskCancellationHandler {
                        try await reader.value
                    } onCancel: {
                        reader.cancel()
                    }
                    guard !Task.isCancelled, fileReadGeneration == gen else { return }
                    isReadingFile = false
                    rawText = content
                    if nameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        nameInput = suggestedFromURL
                    }
                } catch is CancellationError {
                    if fileReadGeneration == gen { isReadingFile = false }
                } catch {
                    guard !Task.isCancelled, fileReadGeneration == gen else { return }
                    isReadingFile = false
                    fileReadError = "读取文件失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                }
            }
        case .failure(let err):
            isReadingFile = false
            fileReadError = "选择文件失败：\(NexusDisplayCopy.friendlyErrorMessage(err))"
        }
    }
}
#endif
