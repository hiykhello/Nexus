#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash `26pt` Bento SimpleDNS configuration card + DNS query inspector + cache controls bar.
internal struct SimpleDnsConfigCard: View {
    let workspace: WorkspaceDocument
    @Binding var draftDns: WorkspaceSimpleDnsConfig
    @Binding var directDnsText: String
    @Binding var remoteDnsText: String
    let onPickRemoteDetour: () -> Void
    let onSave: (WorkspaceSimpleDnsConfig) -> Void

    @Environment(\.nexusTheme) private var theme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    private let dnsStrategies = ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"]

    private var fakeIpv6Valid: Bool {
        draftDns.fakeIpV6Pool.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(draftDns.fakeIpV6Pool)
    }

    var body: some View {
        let detourTitle = NexusDisplayCopy.outboundTargetDisplayTitle(
            workspace.targetDisplayName(for: draftDns.remoteDetourTarget),
            fallbackTag: draftDns.remoteDetourTarget
        )

        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("DNS 配置", systemImage: "server.rack")
                    .font(.headline.weight(.bold))
                Spacer()
                Button("保存") {
                    var updated = draftDns
                    updated.directDns = directDnsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    updated.remoteDns = remoteDnsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    onSave(updated)
                }
                .buttonStyle(NexusProminentButtonStyle())
                .disabled(!fakeIpv6Valid)
            }

            NexusBentoInsetGroup {
                dnsInputRow(label: "直连 DNS", placeholder: "local, 223.5.5.5", text: $directDnsText)
                Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)
                dnsInputRow(label: "远端 DNS", placeholder: "https://1.1.1.1/dns-query", text: $remoteDnsText)
                Rectangle().fill(theme.hairlineBorder).frame(height: 0.75)
                HStack(spacing: 8) {
                    Text("远端前置")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                        .frame(minWidth: 68, alignment: .leading)
                    Button(action: onPickRemoteDetour) {
                        HStack(spacing: 4) {
                            Text(detourTitle).font(.caption.weight(.bold))
                            Image(systemName: "chevron.up.chevron.down").font(.caption2)
                        }
                        .foregroundStyle(theme.accentText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous))
                    }
                    .buttonStyle(NexusPillButtonStyle())
                    Spacer(minLength: 4)
                    strategyMenu
                }
            }

            NexusBentoInsetGroup {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 14) { dnsOptionToggles }
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(), alignment: .leading),
                            GridItem(.flexible(), alignment: .leading),
                        ],
                        alignment: .leading,
                        spacing: 8
                    ) {
                        dnsOptionToggles
                    }
                }
                .font(.caption.weight(.medium))

                if draftDns.fakeIpEnabled {
                    HStack(spacing: 8) {
                        TextField("IPv4 池", text: $draftDns.fakeIpV4Pool)
                            .textFieldStyle(.plain)
                            .font(.caption.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(theme.cardSurface, in: Capsule())
                        TextField("IPv6 池", text: $draftDns.fakeIpV6Pool)
                            .textFieldStyle(.plain)
                            .font(.caption.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(theme.cardSurface, in: Capsule())
                    }
                    if !fakeIpv6Valid {
                        Text("IPv6 池无效")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(theme.danger)
                    }
                }
            }
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }

    private var strategyMenu: some View {
        Menu {
            ForEach(dnsStrategies, id: \.self) { strat in
                Button { draftDns.strategy = strat } label: {
                    if draftDns.strategy == strat {
                        Label(NexusDisplayCopy.dnsStrategyTitle(strat), systemImage: "checkmark")
                    } else {
                        Text(NexusDisplayCopy.dnsStrategyTitle(strat))
                    }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Text(NexusDisplayCopy.dnsStrategyTitle(draftDns.strategy))
                    .font(.caption.weight(.semibold))
                Image(systemName: "chevron.down")
                    .font(.system(size: 9, weight: .bold))
            }
            .foregroundStyle(theme.secondaryInk)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(theme.cardSurface, in: Capsule())
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
    }

    @ViewBuilder
    private func dnsInputRow(label: String, placeholder: String, text: Binding<String>) -> some View {
        let field = TextField(placeholder, text: text)
            .textFieldStyle(.plain)
            .font(.caption.monospaced())
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous))
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
                Text(label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                field
            }
        } else {
            HStack(spacing: 8) {
                Text(label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.secondaryInk)
                    .frame(minWidth: 68, alignment: .leading)
                field
            }
        }
    }

    @ViewBuilder
    private var dnsOptionToggles: some View {
        Toggle("FakeIP", isOn: $draftDns.fakeIpEnabled)
        Toggle("屏蔽 AAAA", isOn: $draftDns.blockAaaa)
        Toggle("屏蔽 HTTPS", isOn: $draftDns.blockSvcbHttps)
        Toggle("系统 Hosts", isOn: $draftDns.useSystemHosts)
    }
}

internal struct DnsInspectorCard: View {
    @Binding var domainInput: String
    @Binding var recordType: String
    @Binding var serverInput: String
    let isCompactLayout: Bool
    let isQueryingDns: Bool
    let dnsError: String?
    let dnsResponse: DnsQueryResponse?
    let onQuery: () -> Void

    @Environment(\.nexusTheme) private var theme
    private let recordTypes = ["A", "AAAA", "CNAME", "HTTPS", "SVCB", "TXT", "MX", "NS", "SRV"]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("DNS 查询", systemImage: "magnifyingglass.circle")
                    .font(.headline.weight(.bold))
                Spacer()
                DeferredSpinnerView(isActive: isQueryingDns)
            }

            if isCompactLayout {
                VStack(alignment: .leading, spacing: 8) {
                    domainField
                    HStack(spacing: 8) {
                        recordTypeMenuPill
                        serverField
                        queryButton
                    }
                }
            } else {
                HStack(spacing: 8) {
                    domainField
                    recordTypeMenuPill
                    serverField.frame(maxWidth: 200)
                    queryButton
                }
            }

            if let err = dnsError, !err.isEmpty {
                Label("查询失败：\(err)", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(theme.danger)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
            }
            if let resp = dnsResponse {
                DnsResponseSummarySection(response: resp)
            }
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }

    private var domainField: some View {
        TextField("输入域名…", text: $domainInput)
            .textFieldStyle(.plain)
            .font(.subheadline.monospaced())
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(theme.wellSurface, in: Capsule())
            .onSubmit(onQuery)
            .accessibilityLabel("域名")
    }

    private var recordTypeMenuPill: some View {
        Menu {
            ForEach(recordTypes, id: \.self) { t in
                Button { recordType = t } label: {
                    if recordType == t { Label(t, systemImage: "checkmark") } else { Text(t) }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Text(recordType).font(.caption.weight(.bold).monospaced())
                Image(systemName: "chevron.down").font(.system(size: 9, weight: .bold))
            }
            .foregroundStyle(theme.accentText)
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .background(theme.wellSurface, in: Capsule())
            #if os(iOS)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            #endif
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
    }

    private var serverField: some View {
        TextField("服务器（可选）", text: $serverInput)
            .textFieldStyle(.plain)
            .font(.caption.monospaced())
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(theme.wellSurface, in: Capsule())
            .onSubmit(onQuery)
    }

    private var queryButton: some View {
        Button("查询", action: onQuery)
            .buttonStyle(NexusProminentButtonStyle())
            .disabled(isQueryingDns || domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    }
}
#endif
