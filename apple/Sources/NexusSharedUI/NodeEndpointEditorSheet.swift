#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Editable form state backing `NodeEndpointEditorSheet` for both manual proxy nodes and L3 endpoints.
internal struct NodeEndpointDraft: Sendable, Equatable {
    var stableId: String
    var existingId: String?
    var existingTag: String
    var existingSubscriptionId: String
    var existingPinned: Bool
    var existingSortOrder: Int

    var category: WorkspaceNodeCategory
    var proto: WorkspaceNodeProtocol
    var name: String
    var server: String
    var portText: String
    var username: String
    var password: String
    var method: String
    var flow: String
    var encryption: String
    var packetEncoding: String
    var detourTarget: String
    var tls: WorkspaceTlsConfig
    var transport: WorkspaceTransportConfig
    var multiplex: WorkspaceMultiplexConfig
    var extra: WorkspaceNodeExtraConfig

    // Comma-separated string helpers for clean cross-platform form editing
    var certPinsText: String
    var sshHostKeysText: String
    var alpnText: String
    var wgLocalAddressesText: String
    var masqueLocalAddressesText: String
    var masqueAdvertiseRoutesText: String
    var tsAdvertiseRoutesText: String
    var mtuText: String

    init(editing outbound: WorkspaceOutbound? = nil, initialCategory: WorkspaceNodeCategory = .proxy) {
        if let ob = outbound {
            let resolvedProto = WorkspaceNodeProtocol.fromWire(ob.node.protocolName) ?? .vless
            self.stableId = ob.id
            self.existingId = ob.id
            self.existingTag = ob.tag
            self.existingSubscriptionId = ob.subscriptionId
            self.existingPinned = ob.pinned
            self.existingSortOrder = ob.sortOrder
            self.category = resolvedProto.category
            self.proto = resolvedProto
            self.name = ob.name
            self.server = ob.node.server
            self.portText = ob.node.port > 0 ? String(ob.node.port) : String(resolvedProto.defaultPort)
            self.username = ob.node.username
            self.password = ob.node.password
            self.method = ob.node.method
            self.flow = ob.node.flow
            self.encryption = ob.node.encryption
            self.packetEncoding = (resolvedProto == .shadowsocks && ob.node.packetEncoding.lowercased() == "v2")
                ? "uot"
                : ob.node.packetEncoding
            self.detourTarget = resolvedProto == .tailscale ? "" : ob.detourTarget
            self.tls = ob.node.tls
            self.transport = ob.node.transport
            self.multiplex = ob.node.multiplex
            var normExtra = ob.node.extra
            if normExtra.snellMode.isEmpty { normExtra.snellMode = "default" }
            if normExtra.tuicCongestionControl.isEmpty { normExtra.tuicCongestionControl = "bbr" }
            if normExtra.naiveProtocol.isEmpty { normExtra.naiveProtocol = "h2" }
            if resolvedProto == .openvpnClient {
                if normExtra.ovpnTransport.isEmpty { normExtra.ovpnTransport = "udp" }
                if normExtra.ovpnCipher.isEmpty { normExtra.ovpnCipher = "aes-256-gcm" }
            }
            if normExtra.ovpnTlsAuthMode == "none" { normExtra.ovpnTlsAuthMode = "" }
            if normExtra.ocTokenMode == "none" { normExtra.ocTokenMode = "" }
            if (resolvedProto == .openvpnClient || resolvedProto == .openconnect) && normExtra.endpointSystem {
                normExtra.endpointOnDemand = false
            }
            self.extra = normExtra
            self.certPinsText = ob.node.tls.certSha256.joined(separator: ", ")
            self.sshHostKeysText = ob.node.extra.sshHostKeySha256.joined(separator: ", ")
            self.alpnText = ob.node.tls.alpn.joined(separator: ", ")
            self.wgLocalAddressesText = ob.node.extra.wgLocalAddresses.joined(separator: ", ")
            self.masqueLocalAddressesText = ob.node.extra.masqueLocalAddresses.joined(separator: ", ")
            self.masqueAdvertiseRoutesText = ob.node.extra.masqueAdvertiseRoutes.joined(separator: ", ")
            self.tsAdvertiseRoutesText = ob.node.extra.tsAdvertiseRoutes.joined(separator: ", ")
            self.mtuText = Self.initialMtuText(for: resolvedProto, extra: ob.node.extra)
        } else {
            let defaultProto: WorkspaceNodeProtocol = initialCategory == .l3Endpoint ? .wireguard : .vless
            let defaults = defaultProto.makeDefaultNodeConfig()
            self.stableId = WorkspaceStore.newOutboundID()
            self.existingId = nil
            self.existingTag = ""
            self.existingSubscriptionId = ""
            self.existingPinned = false
            self.existingSortOrder = 0
            self.category = initialCategory
            self.proto = defaultProto
            self.name = ""
            self.server = defaults.server
            self.portText = String(defaults.port)
            self.username = ""
            self.password = ""
            self.method = defaults.method
            self.flow = ""
            self.encryption = ""
            self.packetEncoding = ""
            self.detourTarget = ""
            self.tls = defaults.tls
            self.transport = defaults.transport
            self.multiplex = defaults.multiplex
            var normExtra = defaults.extra
            if normExtra.snellMode.isEmpty { normExtra.snellMode = "default" }
            if normExtra.tuicCongestionControl.isEmpty { normExtra.tuicCongestionControl = "bbr" }
            if normExtra.naiveProtocol.isEmpty { normExtra.naiveProtocol = "h2" }
            if normExtra.ovpnTlsAuthMode == "none" { normExtra.ovpnTlsAuthMode = "" }
            if normExtra.ocTokenMode == "none" { normExtra.ocTokenMode = "" }
            self.extra = normExtra
            self.certPinsText = ""
            self.sshHostKeysText = ""
            self.alpnText = ""
            self.wgLocalAddressesText = defaults.extra.wgLocalAddresses.joined(separator: ", ")
            self.masqueLocalAddressesText = ""
            self.masqueAdvertiseRoutesText = ""
            self.tsAdvertiseRoutesText = ""
            self.mtuText = Self.initialMtuText(for: defaultProto, extra: defaults.extra)
        }
    }

    mutating func switchProtocol(to nextProto: WorkspaceNodeProtocol) {
        let prevDefaultPort = String(proto.defaultPort)
        let prevWasTorDefault = proto == .tor && server == "127.0.0.1"
        proto = nextProto
        category = nextProto.category
        let defaults = nextProto.makeDefaultNodeConfig()
        if portText.trimmingCharacters(in: .whitespaces).isEmpty || portText == prevDefaultPort {
            portText = String(nextProto.defaultPort)
        }
        if nextProto == .tor && server.trimmingCharacters(in: .whitespaces).isEmpty {
            server = "127.0.0.1"
        } else if prevWasTorDefault && nextProto != .tor {
            server = ""
        }
        if nextProto == .shadowsocks && !WorkspaceNodeProtocol.supportedSs2022Methods.contains(method) {
            method = defaults.method
        }
        if nextProto == .snell && extra.snellVersion != 4 && extra.snellVersion != 6 {
            extra.snellVersion = 6
        }
        if extra.snellMode.isEmpty { extra.snellMode = "default" }
        if extra.tuicCongestionControl.isEmpty { extra.tuicCongestionControl = "bbr" }
        if extra.naiveProtocol.isEmpty { extra.naiveProtocol = "h2" }
        if extra.ovpnTlsAuthMode == "none" { extra.ovpnTlsAuthMode = "" }
        if extra.ocTokenMode == "none" { extra.ocTokenMode = "" }
        if nextProto == .wireguard && wgLocalAddressesText.trimmingCharacters(in: .whitespaces).isEmpty {
            wgLocalAddressesText = defaults.extra.wgLocalAddresses.joined(separator: ", ")
        }
        if nextProto == .masque && extra.masquePath.isEmpty {
            extra.masquePath = defaults.extra.masquePath
        }
        if nextProto == .masqueClient && extra.masquePath.isEmpty {
            extra.masquePath = defaults.extra.masquePath
        }
        if nextProto == .openvpnClient {
            if extra.ovpnTransport.isEmpty { extra.ovpnTransport = defaults.extra.ovpnTransport }
            if extra.ovpnCipher.isEmpty { extra.ovpnCipher = defaults.extra.ovpnCipher }
        }
        if nextProto == .tailscale {
            detourTarget = ""
            if extra.tsControlUrl.isEmpty { extra.tsControlUrl = defaults.extra.tsControlUrl }
        }
        if (nextProto == .openvpnClient || nextProto == .openconnect) && extra.endpointSystem {
            extra.endpointOnDemand = false
        }
        tls.enabled = defaults.tls.enabled
        mtuText = Self.initialMtuText(for: nextProto, extra: extra)
    }

    func buildOutbound() -> WorkspaceOutbound {
        var nextTls = tls
        nextTls.certSha256 = Self.splitCSV(certPinsText)
        nextTls.alpn = Self.splitCSV(alpnText)

        var nextExtra = extra
        nextExtra.sshHostKeySha256 = Self.splitCSV(sshHostKeysText)
        nextExtra.wgLocalAddresses = Self.splitCSV(wgLocalAddressesText)
        nextExtra.masqueLocalAddresses = Self.splitCSV(masqueLocalAddressesText)
        nextExtra.masqueAdvertiseRoutes = Self.splitCSV(masqueAdvertiseRoutesText)
        nextExtra.tsAdvertiseRoutes = Self.splitCSV(tsAdvertiseRoutesText)
        if let parsedMtu = Int(mtuText.trimmingCharacters(in: .whitespacesAndNewlines)), parsedMtu > 0 {
            switch proto {
            case .wireguard: nextExtra.wgMtu = parsedMtu
            case .openvpnClient: nextExtra.ovpnMtu = parsedMtu
            case .openconnect: nextExtra.ocMtu = parsedMtu
            case .masqueClient: nextExtra.masqueMtu = parsedMtu
            default: break
            }
        }
        let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if proto == .masque && nextExtra.masqueMode.isEmpty {
            nextExtra.masqueMode = "connect-udp"
        }
        if proto == .masqueClient && nextExtra.masqueMode.isEmpty {
            nextExtra.masqueMode = "connect-ip"
        }
        if proto == .openvpnClient {
            let effTr = nextExtra.ovpnTransport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if nextExtra.ovpnRemotes.count == 1 && !trimmedServer.isEmpty && port > 0 {
                let hostFmt = trimmedServer.contains(":") && !trimmedServer.hasPrefix("[")
                    ? "[\(trimmedServer)]"
                    : trimmedServer
                nextExtra.ovpnRemotes = ["\(hostFmt):\(port)/\(effTr == "tcp" ? "tcp" : "udp")"]
            }
            let effCipher = nextExtra.ovpnCipher.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !effCipher.isEmpty && !nextExtra.ovpnDataCiphers.isEmpty,
               nextExtra.ovpnDataCiphers.first?.lowercased() != effCipher {
                nextExtra.ovpnDataCiphers = [effCipher] + nextExtra.ovpnDataCiphers.filter { $0.lowercased() != effCipher }
            }
        }
        if (proto == .openvpnClient || proto == .openconnect) && nextExtra.endpointSystem {
            nextExtra.endpointOnDemand = false
        }

        let node = WorkspaceNodeConfig(
            protocolName: proto.rawValue,
            server: trimmedServer,
            port: port,
            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
            password: password,
            method: method.trimmingCharacters(in: .whitespacesAndNewlines),
            flow: flow.trimmingCharacters(in: .whitespacesAndNewlines),
            encryption: encryption.trimmingCharacters(in: .whitespacesAndNewlines),
            packetEncoding: packetEncoding.trimmingCharacters(in: .whitespacesAndNewlines),
            tls: nextTls,
            transport: transport,
            multiplex: multiplex,
            extra: nextExtra
        )
        return WorkspaceOutbound(
            id: existingId ?? stableId,
            tag: existingTag,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            subscriptionId: existingSubscriptionId,
            kind: .protocol,
            node: node,
            detourTarget: proto == .tailscale ? "" : detourTarget,
            detourBroken: false,
            pinned: existingPinned,
            sortOrder: existingSortOrder
        )
    }

    private static func splitCSV(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func initialMtuText(for proto: WorkspaceNodeProtocol, extra: WorkspaceNodeExtraConfig) -> String {
        switch proto {
        case .wireguard: return String(extra.wgMtu > 0 ? extra.wgMtu : 1420)
        case .openvpnClient: return String(extra.ovpnMtu > 0 ? extra.ovpnMtu : 1400)
        case .openconnect: return String(extra.ocMtu > 0 ? extra.ocMtu : 1400)
        case .masqueClient: return String(extra.masqueMtu > 0 ? extra.masqueMtu : 1280)
        default: return "1420"
        }
    }
}

/// Cross-platform matte-instrument modal sheet for creating & editing manual proxy nodes
/// (`outbounds {}`) and L3 endpoints (`endpoints {}`), plus one-click `.ovpn` import.
public struct NodeEndpointEditorSheet: View {
    public let workspace: WorkspaceDocument
    public let editingOutbound: WorkspaceOutbound?
    public let onSave: (WorkspaceOutbound) -> Void
    public let onCancel: () -> Void

    @State private var draft: NodeEndpointDraft
    @State private var showOvpnImporter: Bool = false
    @Environment(\.nexusTheme) private var theme

    public init(
        workspace: WorkspaceDocument,
        editingOutbound: WorkspaceOutbound? = nil,
        initialCategory: WorkspaceNodeCategory = .proxy,
        onSave: @escaping (WorkspaceOutbound) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.workspace = workspace
        self.editingOutbound = editingOutbound
        self.onSave = onSave
        self.onCancel = onCancel
        self._draft = State(initialValue: NodeEndpointDraft(editing: editingOutbound, initialCategory: initialCategory))
    }

    private var availableProtocols: [WorkspaceNodeProtocol] {
        draft.category == .l3Endpoint
            ? WorkspaceNodeProtocol.l3EndpointProtocols
            : WorkspaceNodeProtocol.proxyProtocols
    }

    private var availableDetours: [WorkspaceOutbound] {
        let currentId = draft.existingId ?? ""
        return workspace.outbounds.filter { ob in
            guard ob.id != currentId else { return false }
            if !currentId.isEmpty && workspace.wouldCreateDetourCycle(outboundId: currentId, targetId: ob.id) {
                return false
            }
            return true
        }
    }

    public var body: some View {
        let candidate = draft.buildOutbound()
        let errors = WorkspaceNodeValidator.validate(candidate, in: workspace)
        let detours = availableDetours
        NavigationStack {
            Form {
                if !errors.isEmpty {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(errors.prefix(3)), id: \.self) { err in
                                Label(err.localizedDescription, systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(theme.danger)
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            theme.danger.opacity(theme.pillFillOpacity),
                            in: RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
                        )
                    }
                    #if os(iOS)
                    .listRowBackground(Color.clear)
                    #endif
                }

                Section {
                    if editingOutbound == nil {
                        HStack(spacing: 4) {
                            ForEach(WorkspaceNodeCategory.allCases) { cat in
                                let selected = draft.category == cat
                                Button {
                                    guard cat != draft.category else { return }
                                    draft.category = cat
                                    let nextProto: WorkspaceNodeProtocol = cat == .l3Endpoint ? .wireguard : .vless
                                    draft.switchProtocol(to: nextProto)
                                } label: {
                                    Text(cat.displayTitle)
                                        .font(.caption.weight(selected ? .bold : .semibold))
                                        .foregroundStyle(selected ? theme.accentFillInk : theme.secondaryInk)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 7)
                                        .background(selected ? theme.accentFill : Color.clear, in: Capsule())
                                }
                                .buttonStyle(NexusPillButtonStyle())
                                .accessibilityAddTraits(selected ? .isSelected : [])
                            }
                        }
                        .padding(3)
                        .background(theme.wellSurface, in: Capsule())
                    } else {
                        HStack {
                            Text("类别")
                            Spacer()
                            NexusCapsuleBadge(draft.category.displayTitle, tint: theme.secondaryInk, fill: theme.wellSurface)
                        }
                    }

                    Picker("协议", selection: Binding(
                        get: { draft.proto },
                        set: { draft.switchProtocol(to: $0) }
                    )) {
                        ForEach(availableProtocols) { proto in
                            Text(proto.displayTitle).tag(proto)
                        }
                    }
                    .disabled(editingOutbound != nil)

                    if draft.proto == .openvpnClient {
                        Button {
                            showOvpnImporter = true
                        } label: {
                            Label("导入 .ovpn…", systemImage: "doc.badge.plus")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.accentText)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 7)
                                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                    }
                } header: {
                    HStack(spacing: 6) {
                        Text("协议")
                        NexusCapsuleBadge(draft.proto.displayTitle, tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
                    }
                }
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif

                Section("基础") {
                    TextField("名称", text: $draft.name)
                    if draft.proto != .tailscale {
                        TextField(draft.proto == .tor ? "本地地址" : "地址", text: $draft.server)
                        TextField("端口", text: $draft.portText)
                    }
                    if draft.proto != .tailscale && !detours.isEmpty {
                        Picker("前置出站", selection: $draft.detourTarget) {
                            Text("无").tag("")
                            ForEach(detours) { ob in
                                Text(ob.displayName).tag(ob.id)
                            }
                        }
                    }
                }
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif

                if draft.proto != .tor {
                    NodeEndpointProtocolFieldsSection(draft: $draft)
                }

                if draft.proto.supportsTls {
                    NodeEndpointTlsSection(draft: $draft)
                }
                if draft.proto.supportsTransport {
                    NodeEndpointTransportSection(draft: $draft)
                }
                if draft.proto.supportsMultiplex {
                    NodeEndpointMultiplexSection(draft: $draft)
                }
                if draft.proto.isL3Endpoint {
                    NodeEndpointL3OptionsSection(draft: $draft)
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
            .background(theme.canvasBackground)
            .navigationTitle(editingOutbound == nil ? "新建出站" : "编辑出站")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(editingOutbound == nil ? "创建" : "保存") {
                        onSave(candidate)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!errors.isEmpty)
                }
            }
            .sheet(isPresented: $showOvpnImporter) {
                OvpnImportSheet(
                    onImport: { rawText, suggestedName in
                        if let parsed = try? OvpnImportParser.parse(rawText, suggestedName: suggestedName) {
                            var loaded = NodeEndpointDraft(editing: parsed.outbound)
                            loaded.stableId = draft.stableId
                            loaded.existingId = draft.existingId
                            loaded.existingTag = draft.existingTag
                            loaded.existingSubscriptionId = draft.existingSubscriptionId
                            loaded.existingPinned = draft.existingPinned
                            loaded.existingSortOrder = draft.existingSortOrder
                            if !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                loaded.name = draft.name
                            }
                            draft = loaded
                        }
                        showOvpnImporter = false
                    },
                    onCancel: { showOvpnImporter = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 500, minHeight: 540)
        #endif
    }
}
#endif
