package org.nexus.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.HostCommonConfig
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

private val MTU_PRESETS = listOf(1280, 1400, 1500, 9000)

/**
 * Layer 3 Android Host Adapter Settings card (local-only, never synced with workspace).
 * Hosts Appearance, Run Mode, Split-Tunnel, Local Inbounds, MTU, and host flags
 * (including `autoDetectInterface` & `findProcess`).
 */
@Composable
internal fun HostSettingsCard(
    host: AndroidHostConfig,
    onUpdateHost: (AndroidHostConfig) -> Unit,
    onOpenSplitTunnel: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val reducedMotion = isReducedMotionEnabled()
    val a = host.android
    val c = host.common
    var mixedDraft by rememberSaveable(a.localListen) { mutableStateOf(a.localListen) }
    var httpDraft by rememberSaveable(a.httpListen) { mutableStateOf(a.httpListen) }
    var socksDraft by rememberSaveable(a.socksListen) { mutableStateOf(a.socksListen) }

    fun updateAndroid(transform: (AndroidHostSection) -> AndroidHostSection) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        onUpdateHost(host.copy(android = transform(host.android), inbounds = emptyList()))
    }

    fun updateCommon(transform: (HostCommonConfig) -> HostCommonConfig) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        onUpdateHost(host.copy(common = transform(host.common)))
    }

    OpticalCard(cornerRadius = 12.dp, modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "外观与网络",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                StatusPill(
                    text = "仅本机",
                    containerColor = ext.insetSurface,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            ThemePresetSwatches(
                selectedPreset = a.themePreset,
                dynamicColor = a.dynamicColor,
                surfaceAlpha = a.surfaceAlpha,
                onSelectPreset = { preset -> updateAndroid { it.copy(themePreset = preset) } },
                onToggleDynamicColor = { enabled -> updateAndroid { it.copy(dynamicColor = enabled) } },
                onChangeSurfaceAlpha = { alpha -> updateAndroid { it.copy(surfaceAlpha = alpha) } },
            )

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("运行模式", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OpticalSegmentedControl(
                    options = listOf(
                        AndroidRunMode.VPN.wire to "VPN 隧道",
                        AndroidRunMode.PROXY_ONLY.wire to "本地代理",
                    ),
                    selectedKey = a.runMode.wire,
                    onSelect = { key -> updateAndroid { it.copy(runMode = AndroidRunMode.fromWire(key)) } },
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("分应用", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OpticalSegmentedControl(
                    options = listOf(
                        AndroidPerAppMode.OFF.wire to "关闭",
                        AndroidPerAppMode.EXCLUDE.wire to "排除",
                        AndroidPerAppMode.INCLUDE.wire to "仅代理",
                    ),
                    selectedKey = a.perAppMode.wire,
                    onSelect = { key -> updateAndroid { it.copy(perAppMode = AndroidPerAppMode.fromWire(key)) } },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (onOpenSplitTunnel != null) {
                    OutlinedButton(
                        onClick = onOpenSplitTunnel,
                        shape = RoundedCornerShape(999.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 9.dp),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp),
                    ) {
                        Icon(painterResource(R.drawable.ic_apps), null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        val modeText = when (a.perAppMode) {
                            AndroidPerAppMode.OFF -> "应用列表"
                            AndroidPerAppMode.EXCLUDE -> "排除应用 (${a.perAppPackages.size})"
                            AndroidPerAppMode.INCLUDE -> "代理应用 (${a.perAppPackages.size})"
                        }
                        Text(modeText, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "本地入站",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    Surface(
                        onClick = { updateAndroid { it.copy(allowLan = !it.allowLan) } },
                        shape = RoundedCornerShape(999.dp),
                        color = if (a.allowLan) MaterialTheme.colorScheme.primary.copy(alpha = if (ext.isDark) 0.22f else 0.12f) else ext.wellSurface,
                        border = BorderStroke(1.dp, if (a.allowLan) MaterialTheme.colorScheme.primary.copy(alpha = 0.72f) else ext.hairline),
                    ) {
                        Text(
                            text = if (a.allowLan) "允许局域网" else "仅本机",
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = if (a.allowLan) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AndroidInboundProtoTile(
                        title = "Mixed",
                        port = AndroidHostConfig.parseHostPort(a.localListen)?.second ?: 10808,
                        active = a.enableLocalProxy,
                        onClick = { updateAndroid { it.copy(enableLocalProxy = !it.enableLocalProxy) } },
                        modifier = Modifier.weight(1f),
                    )
                    AndroidInboundProtoTile(
                        title = "HTTP",
                        port = AndroidHostConfig.parseHostPort(a.httpListen)?.second ?: 10809,
                        active = a.enableHttp,
                        onClick = { updateAndroid { it.copy(enableHttp = !it.enableHttp) } },
                        modifier = Modifier.weight(1f),
                    )
                    AndroidInboundProtoTile(
                        title = "SOCKS5",
                        port = AndroidHostConfig.parseHostPort(a.socksListen)?.second ?: 10806,
                        active = a.enableSocks,
                        onClick = { updateAndroid { it.copy(enableSocks = !it.enableSocks) } },
                        modifier = Modifier.weight(1f),
                    )
                }

                val expandSpec = expandVertically(tween(if (reducedMotion) 0 else 170, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 150))
                val shrinkSpec = shrinkVertically(tween(if (reducedMotion) 0 else 130, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 110))

                AnimatedVisibility(visible = a.enableLocalProxy, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow("Mixed 地址", mixedDraft, a.localListen, { mixedDraft = it }) {
                        updateAndroid { it.copy(localListen = mixedDraft.trim()) }
                    }
                }
                AnimatedVisibility(visible = a.enableHttp, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow("HTTP 地址", httpDraft, a.httpListen, { httpDraft = it }) {
                        updateAndroid { it.copy(httpListen = httpDraft.trim()) }
                    }
                }
                AnimatedVisibility(visible = a.enableSocks, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow("SOCKS5 地址", socksDraft, a.socksListen, { socksDraft = it }) {
                        updateAndroid { it.copy(socksListen = socksDraft.trim()) }
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("TUN MTU", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                    Text(AndroidHostConfig.formatActiveInboundsSummary(a), style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    MTU_PRESETS.forEach { preset ->
                        val active = a.tunMtu == preset
                        val accent = MaterialTheme.colorScheme.primary
                        Surface(
                            onClick = { updateAndroid { it.copy(tunMtu = preset) } },
                            shape = RoundedCornerShape(999.dp),
                            color = if (active) accent.copy(alpha = if (ext.isDark) 0.24f else 0.14f) else ext.wellSurface,
                            border = BorderStroke(1.dp, if (active) accent.copy(alpha = 0.72f) else ext.hairline),
                            modifier = Modifier.weight(1f).minimumInteractiveComponentSize().heightIn(min = 44.dp),
                        ) {
                            Row(
                                modifier = Modifier.padding(vertical = 9.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "$preset",
                                    style = NexusNumericStyles.monoBadge,
                                    fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                    color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    HostToggleItem("自动探测网卡", c.autoDetectInterface) { v -> updateCommon { it.copy(autoDetectInterface = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("进程识别", c.findProcess) { v -> updateCommon { it.copy(findProcess = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("排除本应用", a.excludeSelfFromVpn) { v -> updateAndroid { it.copy(excludeSelfFromVpn = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("允许绕过 VPN", a.allowBypass) { v -> updateAndroid { it.copy(allowBypass = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("绕过局域网", a.bypassLan) { v -> updateAndroid { it.copy(bypassLan = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("IPv6 隧道", a.enableIpv6) { v -> updateAndroid { it.copy(enableIpv6 = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("附加 HTTP 代理", a.appendHttpProxy) { v -> updateAndroid { it.copy(appendHttpProxy = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("开机自启", a.autoStartOnBoot) { v -> updateAndroid { it.copy(autoStartOnBoot = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem("息屏省电", a.dozePauseEnabled && a.screenOffPauseStats) { v ->
                        updateAndroid { it.copy(dozePauseEnabled = v, screenOffPauseStats = v) }
                    }
                }
            }
        }
    }
}

@Composable
private fun HostToggleItem(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun InboundListenEditRow(
    label: String,
    draft: String,
    saved: String,
    onDraftChange: (String) -> Unit,
    onApply: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = draft,
            onValueChange = onDraftChange,
            label = { Text(label) },
            shape = RoundedCornerShape(8.dp),
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        OutlinedButton(
            enabled = draft.trim().isNotEmpty() && draft.trim() != saved,
            shape = RoundedCornerShape(8.dp),
            modifier = Modifier.heightIn(min = 48.dp),
            onClick = onApply,
        ) {
            Text("应用")
        }
    }
}
