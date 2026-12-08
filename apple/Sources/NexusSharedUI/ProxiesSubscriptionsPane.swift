#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Material You Bento Subscriptions (`订阅`) subtab under `Proxies` (`Groups | Nodes | Subs`):
/// - `22pt` Bento header bar with count capsule & prominent add CTA
/// - `26pt` continuous-corner FlClash Subscription Bento cards with node-count pill, circular icon
///   actions, clean rounded `8pt` quota bar, usage/expiry metadata, and URL readout
public struct ProxiesSubscriptionsPane: View {
    public let workspace: WorkspaceDocument
    public let refreshingSubscriptionIds: Set<String>
    public let onAddSubscription: (String, String, WorkspaceSubscriptionKind) -> Void
    public let onEditSubscription: ((WorkspaceSubscriptionItem) -> Void)?
    public let onRefreshSubscription: (String) -> Void
    public let onDeleteSubscription: (String) -> Void

    @State private var showAddSheet: Bool = false
    @State private var editingSubscription: WorkspaceSubscriptionItem?
    @State private var draftName: String = ""
    @State private var draftURL: String = ""
    @State private var draftKind: WorkspaceSubscriptionKind = .nodeList
    @State private var pendingDeleteSub: WorkspaceSubscriptionItem?
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    public init(
        workspace: WorkspaceDocument,
        refreshingSubscriptionIds: Set<String> = [],
        onAddSubscription: @escaping (String, String, WorkspaceSubscriptionKind) -> Void,
        onEditSubscription: ((WorkspaceSubscriptionItem) -> Void)? = nil,
        onRefreshSubscription: @escaping (String) -> Void,
        onDeleteSubscription: @escaping (String) -> Void
    ) {
        self.workspace = workspace
        self.refreshingSubscriptionIds = refreshingSubscriptionIds
        self.onAddSubscription = onAddSubscription
        self.onEditSubscription = onEditSubscription
        self.onRefreshSubscription = onRefreshSubscription
        self.onDeleteSubscription = onDeleteSubscription
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("订阅")
                    .font(.headline.weight(.bold))
                NexusCapsuleBadge("\(workspace.subscriptions.count)", tint: theme.secondaryInk, fill: theme.wellSurface)
                Spacer()
                Button {
                    editingSubscription = nil
                    draftName = ""
                    draftURL = ""
                    draftKind = .nodeList
                    showAddSheet = true
                } label: {
                    Label("添加", systemImage: "plus")
                }
                .buttonStyle(NexusProminentButtonStyle())
            }
            .bentoCard(padding: 14, cornerRadius: NexusCornerRadius.modeBar)

            if workspace.subscriptions.isEmpty {
                ContentUnavailableView {
                    Label("暂无订阅", systemImage: "antenna.radiowaves.left.and.right")
                } actions: {
                    Button("添加订阅") {
                        draftName = ""
                        draftURL = ""
                        draftKind = .nodeList
                        showAddSheet = true
                    }
                    .buttonStyle(NexusProminentButtonStyle())
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 12) {
                        ForEach(workspace.subscriptions) { sub in
                            let nodeCount = workspace.outbounds.filter { $0.subscriptionId == sub.id }.count
                            SubscriptionBentoCard(
                                subscription: sub,
                                nodeCount: nodeCount,
                                isRefreshing: refreshingSubscriptionIds.contains(sub.id),
                                onEdit: onEditSubscription != nil ? {
                                    editingSubscription = sub
                                    draftName = sub.name
                                    draftURL = WorkspaceSecretVault.hasAnyKeychainScheme(sub.url) ? "" : sub.url
                                    draftKind = sub.kind
                                    showAddSheet = true
                                } : nil,
                                onRefresh: { onRefreshSubscription(sub.id) },
                                onDelete: { pendingDeleteSub = sub }
                            )
                        }
                    }
                    .padding(.bottom, 8)
                }
            }
        }
        .sheet(isPresented: $showAddSheet) {
            addSubscriptionSheet
        }
        .confirmationDialog(
            "删除订阅“\(pendingDeleteSub?.displayName ?? "")”？",
            isPresented: Binding(
                get: { pendingDeleteSub != nil },
                set: { if !$0 { pendingDeleteSub = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                if let target = pendingDeleteSub { onDeleteSubscription(target.id) }
                pendingDeleteSub = nil
            }
            Button("取消", role: .cancel) { pendingDeleteSub = nil }
        }
    }

    private var addSubscriptionSheet: some View {
        let inputShape = RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous)
        let increased = contrast == .increased
        return NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    NexusBentoInsetGroup {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("名称")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                            TextField("例如：主力订阅", text: $draftName)
                                .textFieldStyle(.plain)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(theme.cardSurface, in: inputShape)
                                .overlay(
                                    inputShape.strokeBorder(
                                        increased ? theme.strongBorder : theme.hairlineBorder,
                                        lineWidth: increased ? 1.5 : 0.75
                                    )
                                )
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("订阅链接")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                            TextField("https://…", text: $draftURL)
                                .textFieldStyle(.plain)
                                .font(.caption.monospaced())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(theme.cardSurface, in: inputShape)
                                .overlay(
                                    inputShape.strokeBorder(
                                        increased ? theme.strongBorder : theme.hairlineBorder,
                                        lineWidth: increased ? 1.5 : 0.75
                                    )
                                )
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("订阅类型")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                            HStack(spacing: 4) {
                                ForEach(WorkspaceSubscriptionKind.allCases, id: \.self) { kind in
                                    let selected = draftKind == kind
                                    Button {
                                        draftKind = kind
                                    } label: {
                                        Text(kind.badgeTitle)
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
                            .background(theme.cardSurface, in: Capsule())
                            .overlay(
                                Capsule().strokeBorder(
                                    increased ? theme.strongBorder : theme.hairlineBorder,
                                    lineWidth: increased ? 1.5 : 0.75
                                )
                            )
                        }
                    }
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
            .navigationTitle(editingSubscription == nil ? "添加订阅" : "编辑订阅")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showAddSheet = false; editingSubscription = nil }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(editingSubscription == nil ? "添加" : "保存") {
                        let url = draftURL.trimmingCharacters(in: .whitespacesAndNewlines)
                        let name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                        if var existing = editingSubscription, let onEditSubscription {
                            existing.name = name.isEmpty ? existing.name : name
                            if !url.isEmpty { existing.url = url }
                            existing.kind = draftKind
                            onEditSubscription(existing)
                            editingSubscription = nil
                            showAddSheet = false
                        } else if !url.isEmpty {
                            onAddSubscription(name.isEmpty ? "订阅" : name, url, draftKind)
                            showAddSheet = false
                        }
                    }
                    .disabled(editingSubscription == nil && draftURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 300)
        #endif
    }
}

private struct SubscriptionBentoCard: View {
    let subscription: WorkspaceSubscriptionItem
    let nodeCount: Int
    let isRefreshing: Bool
    let onEdit: (() -> Void)?
    let onRefresh: () -> Void
    let onDelete: () -> Void

    @Environment(\.nexusTheme) private var theme

    private var updatedAtLabel: String? {
        guard subscription.updatedAtMs > 0 else { return nil }
        let date = Date(timeIntervalSince1970: TimeInterval(subscription.updatedAtMs) / 1000.0)
        let cal = Calendar(identifier: .gregorian)
        let c = cal.dateComponents([.month, .day, .hour, .minute], from: date)
        return String(format: "%02d-%02d %02d:%02d", c.month ?? 1, c.day ?? 1, c.hour ?? 0, c.minute ?? 0)
    }

    private var displayURL: String? {
        guard !subscription.url.isEmpty else { return nil }
        return WorkspaceSecretVault.hasAnyKeychainScheme(subscription.url)
            ? "钥匙串凭据"
            : subscription.url
    }

    private var expiryInfo: (text: String, isExpired: Bool)? {
        guard subscription.usage.expireUnixSec > 0 else { return nil }
        let expireDate = Date(timeIntervalSince1970: TimeInterval(subscription.usage.expireUnixSec))
        let cal = Calendar(identifier: .gregorian)
        let comps = cal.dateComponents([.year, .month, .day], from: expireDate)
        let y = comps.year ?? 1970
        let m = comps.month ?? 1
        let d = comps.day ?? 1
        let formatted = String(format: "%04d-%02d-%02d", y, m, d)
        let expired = expireDate < Date()
        return (expired ? "已过期 \(formatted)" : "到期 \(formatted)", expired)
    }

    var body: some View {
        let used = UInt64(max(0, subscription.usage.usedBytes))
        let total = UInt64(max(1, subscription.usage.totalBytes))
        let fraction = subscription.usage.hasQuota ? min(1.0, Double(used) / Double(total)) : 0
        let barTint: Color = fraction >= 0.90
            ? theme.danger
            : (fraction >= 0.75 ? theme.warning : theme.signalEmeraldFill)
        let barTextTint: Color = fraction >= 0.90
            ? theme.danger
            : (fraction >= 0.75 ? theme.warning : theme.signalEmerald)

        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(subscription.displayName)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    HStack(spacing: 6) {
                        NexusCapsuleBadge(
                            "\(nodeCount) 出站",
                            tint: theme.accentText,
                            fill: theme.accentFill.opacity(theme.pillFillOpacity)
                        )
                        NexusCapsuleBadge(
                            subscription.kind.badgeTitle,
                            tint: theme.secondaryInk,
                            fill: theme.wellSurface
                        )
                        if let updatedText = updatedAtLabel {
                            NexusCapsuleBadge(
                                updatedText,
                                tint: theme.secondaryInk,
                                fill: theme.wellSurface
                            )
                        }
                        if subscription.defaultDetourBroken {
                            NexusCapsuleBadge(
                                "前置缺失",
                                tint: theme.danger,
                                fill: theme.danger.opacity(theme.pillFillOpacity)
                            )
                        }
                    }
                }

                Spacer(minLength: 6)

                HStack(spacing: 8) {
                    if let onEdit {
                        NexusCircleIconButton(
                            systemImage: "pencil",
                            tint: theme.secondaryInk,
                            fill: theme.wellSurface,
                            tooltip: "编辑订阅",
                            action: onEdit
                        )
                    }
                    if isRefreshing {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 34, height: 34)
                    } else {
                        NexusCircleIconButton(
                            systemImage: "arrow.clockwise",
                            tint: theme.accentText,
                            fill: theme.accentFill.opacity(theme.pillFillOpacity),
                            tooltip: "更新订阅",
                            action: onRefresh
                        )
                    }
                    NexusCircleIconButton(
                        systemImage: "trash",
                        tint: theme.danger,
                        fill: theme.danger.opacity(theme.pillFillOpacity),
                        tooltip: "删除订阅",
                        role: .destructive,
                        action: onDelete
                    )
                }
            }

            if displayURL != nil || subscription.usage.hasQuota || expiryInfo != nil {
                NexusBentoInsetGroup(padding: 12) {
                    if let url = displayURL {
                        HStack(spacing: 6) {
                            Image(systemName: "link")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(theme.secondaryInk)
                                .accessibilityHidden(true)
                            Text(url)
                                .font(.caption.monospaced())
                                .foregroundStyle(theme.secondaryInk)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }

                    if subscription.usage.hasQuota {
                        SubscriptionQuotaBar(fraction: fraction, tint: barTint)
                    }

                    if subscription.usage.hasQuota || expiryInfo != nil {
                        HStack(spacing: 8) {
                            if subscription.usage.hasQuota {
                                Text("\(NexusByteFormat.bytes(used)) / \(NexusByteFormat.bytes(total))")
                                    .font(.caption.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(Color.primary)
                                Text(String(format: "%.0f%%", fraction * 100))
                                    .font(.caption2.weight(.bold).monospacedDigit())
                                    .foregroundStyle(barTextTint)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(barTextTint.opacity(theme.pillFillOpacity), in: Capsule())
                            }
                            Spacer(minLength: 4)
                            if let expiry = expiryInfo {
                                Text(expiry.text)
                                    .font(.caption2.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(expiry.isExpired ? theme.danger : theme.secondaryInk)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(
                                        expiry.isExpired ? theme.danger.opacity(theme.pillFillOpacity) : theme.cardSurface,
                                        in: Capsule()
                                    )
                            }
                        }
                    }
                }
            }
        }
        .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
    }
}

/// Clean rounded `8pt` quota bar rendered with Canvas for crisp FlClash Bento aesthetics.
private struct SubscriptionQuotaBar: View {
    let fraction: Double
    let tint: Color
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Canvas { context, size in
            guard size.width > 0, size.height > 0 else { return }
            let trackRect = CGRect(origin: .zero, size: size)
            context.fill(Path(roundedRect: trackRect, cornerRadius: 4), with: .color(theme.insetSurface))
            let clamped = min(1.0, max(0.0, fraction))
            if clamped > 0 {
                let width = min(size.width, max(8.0, size.width * CGFloat(clamped)))
                let fillRect = CGRect(x: 0, y: 0, width: width, height: size.height)
                context.fill(Path(roundedRect: fillRect, cornerRadius: 4), with: .color(tint))
            }
        }
        .frame(height: 8)
        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
        .accessibilityHidden(true)
    }
}
#endif
