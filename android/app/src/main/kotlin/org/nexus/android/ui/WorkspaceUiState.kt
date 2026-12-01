package org.nexus.android.ui

import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.RuntimeComponentsSnapshot
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.DnsConfig
import org.nexus.android.bridge.workspace.FullTemplateConfig
import org.nexus.android.bridge.workspace.ProfileItem
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.UdpProbeKind
import org.nexus.android.bridge.workspace.UdpProbeResult
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument

data class RuntimeHealthUi(
    val restartRequired: Boolean = false,
    val restartReasons: List<String> = emptyList(),
    val components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
) {
    val hasDegradedComponents: Boolean get() = !components.allHealthy
    val needsAttention: Boolean get() = restartRequired || hasDegradedComponents
}

internal fun resolveRuntimeHealthUi(
    running: Boolean,
    liveStatus: LiveStatusSnapshot?,
    workspaceHealth: RuntimeHealthUi,
): RuntimeHealthUi {
    if (!running) return RuntimeHealthUi()
    val restartRequired = (liveStatus?.restartRequired == true) || workspaceHealth.restartRequired
    val reasons = buildList {
        liveStatus?.restartReasons?.forEach { if (it.isNotBlank() && it !in this) add(it) }
        workspaceHealth.restartReasons.forEach { if (it.isNotBlank() && it !in this) add(it) }
    }
    val components = liveStatus?.components ?: workspaceHealth.components
    return RuntimeHealthUi(
        restartRequired = restartRequired,
        restartReasons = reasons,
        components = components,
    )
}

internal fun formatRestartReasonLabel(reason: String): String = when (reason.trim().lowercase()) {
    "listeners", "inbounds" -> "监听入站"
    "dns" -> "DNS 引擎"
    "tun" -> "TUN 隧道"
    "workers" -> "工作线程"
    "control", "control_api" -> "控制接口"
    else -> reason.trim().ifEmpty { "配置变更" }
}

data class SyncConflictUi(
    val direction: String, // "push" | "pull"
    val remoteRevision: Long,
    val remoteDevice: String,
    val remoteEtag: String,
    val message: String,
)

/**
 * Unannotated container holding `WorkspaceDocument` (which contains unbounded `List<ProfileItem>`)
 * so Compose Strong Skipping uses O(1) reference equality (`===`) instead of O(N) deep `.equals()`.
 */
data class WorkspaceUiState(
    val document: WorkspaceDocument = WorkspaceDocument(),
    val host: AndroidHostConfig = AndroidHostConfig(),
    val activeProfileId: String = "",
    val outboundMode: String = "rule",
    val selectorTag: String = "proxy",
    val selectorMembers: List<String> = emptyList(),
    val isRefreshingSub: Boolean = false,
    val isSyncing: Boolean = false,
    val syncConflict: SyncConflictUi? = null,
    val isProbingUdp: Boolean = false,
    val udpProbeResult: UdpProbeResult? = null,
    val runtimeHealth: RuntimeHealthUi = RuntimeHealthUi(),
) {
    val activeProfile: ProfileItem?
        get() = document.profiles.firstOrNull { it.id == activeProfileId }
            ?: document.profiles.firstOrNull()

    val activeProfileTitle: String
        get() = activeProfile?.remarks?.ifBlank { activeProfile?.id.orEmpty() }
            ?.ifBlank { "默认配置" }
            ?: "默认配置"

    val hasAnyRemoteProfile: Boolean
        get() = document.profiles.any { it.id != WorkspaceDefaults.DEFAULT_DIRECT_PROFILE_ID }
}

data class WorkspaceUiActions(
    val onSelectProfile: suspend (String) -> String = { "" },
    val onSaveProfile: suspend (profile: ProfileItem, isEdit: Boolean) -> String = { _, _ -> "" },
    val onDeleteProfile: suspend (String) -> String = { "" },
    val onAddSubscription: suspend (name: String, url: String) -> String = { _, _ -> "" },
    val onSaveSubscription: suspend (sub: SubscriptionItem, fetchNow: Boolean) -> String = { _, _ -> "" },
    val onDeleteSubscription: suspend (subId: String) -> String = { "" },
    val onRefreshSubscription: suspend (subId: String) -> String = { "" },
    val onRefreshAllSubscriptions: suspend () -> String = { "" },
    val onUpdateSubscriptionChain: suspend (subId: String, prevId: String, nextId: String) -> String = { _, _, _ -> "" },
    val onSelectRoutingProfile: suspend (routingId: String) -> String = { "" },
    val onSaveRoutingStrategy: suspend (
        newPresetName: String,
        domainStrategy: String,
        defaultOutbound: String,
        autoDetectInterface: Boolean,
        findProcess: Boolean,
    ) -> String = { _, _, _, _, _ -> "" },
    val onAddRoutingRule: suspend (RoutingRuleItem) -> String = { "" },
    val onToggleRoutingRule: suspend (ruleId: String, enabled: Boolean) -> String = { _, _ -> "" },
    val onDeleteRoutingRule: suspend (ruleId: String) -> String = { "" },
    val onUpdateRoutingFlags: suspend (autoDetectInterface: Boolean, findProcess: Boolean) -> String = { _, _ -> "" },
    val onSaveRuleSetAsset: suspend (RuleSetAsset) -> String = { "" },
    val onDeleteRuleSetAsset: suspend (tag: String) -> String = { "" },
    val onUpdateDns: suspend (DnsConfig) -> String = { "" },
    val onUpdateFullTemplate: suspend (FullTemplateConfig) -> String = { "" },
    val onUpdateHost: suspend (AndroidHostConfig) -> String = { "" },
    val onUpdateSyncSettings: suspend (
        url: String,
        username: String,
        password: String,
        passphrase: String,
        deviceLabel: String,
    ) -> String = { _, _, _, _, _ -> "" },
    val onImportWorkspaceJson: suspend (String) -> String = { "" },
    val onExportShareUri: suspend (profileId: String) -> Pair<String?, String> = { null to "" },
    val onImportShareUri: suspend (uri: String) -> String = { "" },
    val onPushWebDav: suspend (forceOverwrite: Boolean) -> String = { "" },
    val onPullWebDav: suspend (forceOverwrite: Boolean) -> String = { "" },
    val onDismissSyncConflict: () -> Unit = {},
    val onRunUdpProbe: suspend (UdpProbeKind) -> String = { "" },
)
