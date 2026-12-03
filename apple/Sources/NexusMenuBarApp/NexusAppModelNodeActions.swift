#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Manual proxy node, L3 endpoint CRUD, and `.ovpn` profile import actions for `NexusAppModel`.
extension NexusAppModel {
    func saveManualOutbound(_ outbound: WorkspaceOutbound) async {
        guard ensureStorageWritable() else { return }
        let isEdit = workspace.outbounds.contains(where: { $0.id == outbound.id })
        do {
            let next = try workspace.upsertingManualOutbound(outbound)
            let label = outbound.displayName
            await saveWorkspaceDocument(next, successStatus: isEdit ? "已保存 \(label)" : "已新建 \(label)")
        } catch {
            actionErrorMessage = "节点校验失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func importOvpnConfig(_ rawText: String, suggestedName: String? = nil) async {
        guard ensureStorageWritable() else { return }
        var createdOutboundID: String?
        do {
            let existing = Set(workspace.outbounds.map(\.id))
            let result = try OvpnImportParser.parse(
                rawText,
                suggestedName: suggestedName,
                existingIDs: existing,
                secretVault: workspaceSecretVault
            )
            createdOutboundID = result.outbound.id
            let next = try workspace.upsertingManualOutbound(result.outbound)
            let saved = await saveWorkspaceDocument(next, successStatus: "已导入 OpenVPN 端点 \(result.outbound.displayName)")
            if !saved, let id = createdOutboundID {
                workspaceSecretVault.deleteSecrets(forOutboundID: id)
            }
        } catch {
            if let id = createdOutboundID {
                workspaceSecretVault.deleteSecrets(forOutboundID: id)
            }
            actionErrorMessage = "导入 .ovpn 失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }
}
#endif
