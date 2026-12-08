package org.nexus.android.ui

import android.content.ClipData
import android.content.ClipboardManager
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
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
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
    onFeedback: ((String) -> Unit)? = null,
    focusTarget: SettingsSectionTarget? = null,
    focusNonce: Int = 0,
    onConsumeFocus: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val isEn = LocalNexusLang.current
    val largeFont = LocalDensity.current.fontScale >= 1.5f
    val reducedMotion = isReducedMotionEnabled()
    val expandSpec = expandVertically(tween(if (reducedMotion) 0 else 170, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 150))
    val shrinkSpec = shrinkVertically(tween(if (reducedMotion) 0 else 130, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 110))
    val a = host.android
    val c = host.common
    var mixedDraft by rememberSaveable(a.localListen) { mutableStateOf(a.localListen) }
    var httpDraft by rememberSaveable(a.httpListen) { mutableStateOf(a.httpListen) }
    var socksDraft by rememberSaveable(a.socksListen) { mutableStateOf(a.socksListen) }
    var showTunDetails by rememberSaveable { mutableStateOf(true) }
    val inboundsBringIntoView = remember { BringIntoViewRequester() }
    val tunBringIntoView = remember { BringIntoViewRequester() }

    LaunchedEffect(focusTarget, focusNonce) {
        if (focusTarget == null || focusNonce <= 0) return@LaunchedEffect
        val expandedTun = focusTarget == SettingsSectionTarget.TUN && !showTunDetails
        if (expandedTun) showTunDetails = true
        withFrameNanos { }
        if (expandedTun) withFrameNanos { }
        when (focusTarget) {
            SettingsSectionTarget.LOCAL_INBOUNDS -> inboundsBringIntoView.bringIntoView()
            SettingsSectionTarget.TUN -> tunBringIntoView.bringIntoView()
        }
        onConsumeFocus()
    }

    fun copyAddress(addr: String) {
        if (addr.isBlank()) return
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        context.getSystemService(ClipboardManager::class.java)
            ?.setPrimaryClip(ClipData.newPlainText("nexus-inbound", addr))
        onFeedback?.invoke(if (isEn) "Copied $addr" else "已复制 $addr")
    }

    fun updateAndroid(transform: (AndroidHostSection) -> AndroidHostSection) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        onUpdateHost(host.copy(android = transform(host.android)))
    }

    fun updateCommon(transform: (HostCommonConfig) -> HostCommonConfig) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        onUpdateHost(host.copy(common = transform(host.common)))
    }

    OpticalCard(cornerRadius = 16.dp, modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = nxT("外观与网络", "Appearance & Network"),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
            )

            ThemePresetSwatches(
                selectedPreset = a.themePreset,
                dynamicColor = a.dynamicColor,
                surfaceAlpha = a.surfaceAlpha,
                appLanguage = a.appLanguage,
                onSelectPreset = { preset -> updateAndroid { it.copy(themePreset = preset) } },
                onToggleDynamicColor = { enabled -> updateAndroid { it.copy(dynamicColor = enabled) } },
                onChangeSurfaceAlpha = { alpha ->
                    if (alpha != host.android.surfaceAlpha) {
                        onUpdateHost(host.copy(android = host.android.copy(surfaceAlpha = alpha)))
                    }
                },
                onSelectLanguage = { lang -> updateAndroid { it.copy(appLanguage = lang) } },
            )

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(nxT("运行模式", "Run Mode"), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OpticalSegmentedControl(
                    options = listOf(
                        AndroidRunMode.VPN.wire to "TUN",
                        AndroidRunMode.PROXY_ONLY.wire to nxT("仅代理", "Proxy Only"),
                    ),
                    selectedKey = a.runMode.wire,
                    onSelect = { key -> updateAndroid { it.copy(runMode = AndroidRunMode.fromWire(key)) } },
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(nxT("分应用", "Per-App"), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OpticalSegmentedControl(
                    options = listOf(
                        AndroidPerAppMode.OFF.wire to nxT("关闭", "Off"),
                        AndroidPerAppMode.EXCLUDE.wire to nxT("排除", "Bypass"),
                        AndroidPerAppMode.INCLUDE.wire to nxT("仅代理", "Include"),
                    ),
                    selectedKey = a.perAppMode.wire,
                    onSelect = { key -> updateAndroid { it.copy(perAppMode = AndroidPerAppMode.fromWire(key)) } },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (onOpenSplitTunnel != null) {
                    OutlinedButton(
                        onClick = onOpenSplitTunnel,
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 9.dp),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Icon(painterResource(R.drawable.ic_apps), null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        val modeText = when (a.perAppMode) {
                            AndroidPerAppMode.OFF -> nxT("应用列表", "App List")
                            AndroidPerAppMode.EXCLUDE, AndroidPerAppMode.INCLUDE -> nxT("分应用 (${a.perAppPackages.size})", "Per-App (${a.perAppPackages.size})")
                        }
                        Text(modeText, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth().bringIntoViewRequester(inboundsBringIntoView),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = nxT("本地入站", "Local Inbounds"),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    Surface(
                        onClick = { updateAndroid { it.copy(allowLan = !it.allowLan) } },
                        shape = RoundedCornerShape(9.dp),
                        color = if (a.allowLan) MaterialTheme.colorScheme.primary else ext.wellSurface,
                        border = if (!a.allowLan) BorderStroke(0.75.dp, ext.hairline) else null,
                        modifier = Modifier.minimumInteractiveComponentSize(),
                    ) {
                        Text(
                            text = if (a.allowLan) nxT("允许局域网", "Allow LAN") else nxT("仅本机", "Localhost"),
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = if (a.allowLan) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }
                }

                InboundProtoTilesGrid(
                    compact = rememberWindowSizeClass() == NexusWindowSizeClass.COMPACT,
                    mixedPort = AndroidHostConfig.parseHostPort(a.localListen)?.second ?: 10808,
                    mixedActive = a.enableLocalProxy,
                    httpPort = AndroidHostConfig.parseHostPort(a.httpListen)?.second ?: 10809,
                    httpActive = a.enableHttp,
                    socksPort = AndroidHostConfig.parseHostPort(a.socksListen)?.second ?: 10806,
                    socksActive = a.enableSocks,
                    onToggleMixed = { updateAndroid { it.copy(enableLocalProxy = !it.enableLocalProxy) } },
                    onToggleHttp = { updateAndroid { it.copy(enableHttp = !it.enableHttp) } },
                    onToggleSocks = { updateAndroid { it.copy(enableSocks = !it.enableSocks) } },
                )

                AnimatedVisibility(visible = a.enableLocalProxy, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow(
                        label = "Mixed 地址",
                        draft = mixedDraft,
                        saved = a.localListen,
                        defaultListen = "127.0.0.1:10808",
                        onDraftChange = { mixedDraft = it },
                        onCopy = { copyAddress(mixedDraft.trim().ifEmpty { "127.0.0.1:10808" }) },
                        onResetDefault = {
                            mixedDraft = "127.0.0.1:10808"
                            updateAndroid { it.copy(localListen = "127.0.0.1:10808") }
                        },
                        onApply = { updateAndroid { it.copy(localListen = mixedDraft.trim()) } },
                    )
                }
                AnimatedVisibility(visible = a.enableHttp, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow(
                        label = "HTTP 地址",
                        draft = httpDraft,
                        saved = a.httpListen,
                        defaultListen = "127.0.0.1:10809",
                        onDraftChange = { httpDraft = it },
                        onCopy = { copyAddress(httpDraft.trim().ifEmpty { "127.0.0.1:10809" }) },
                        onResetDefault = {
                            httpDraft = "127.0.0.1:10809"
                            updateAndroid { it.copy(httpListen = "127.0.0.1:10809") }
                        },
                        onApply = { updateAndroid { it.copy(httpListen = httpDraft.trim()) } },
                    )
                }
                AnimatedVisibility(visible = a.enableSocks, enter = expandSpec, exit = shrinkSpec) {
                    InboundListenEditRow(
                        label = "SOCKS5",
                        draft = socksDraft,
                        saved = a.socksListen,
                        defaultListen = "127.0.0.1:10806",
                        onDraftChange = { socksDraft = it },
                        onCopy = { copyAddress(socksDraft.trim().ifEmpty { "127.0.0.1:10806" }) },
                        onResetDefault = {
                            socksDraft = "127.0.0.1:10806"
                            updateAndroid { it.copy(socksListen = "127.0.0.1:10806") }
                        },
                        onApply = { updateAndroid { it.copy(socksListen = socksDraft.trim()) } },
                    )
                }
                if (a.enableLocalProxy || a.enableHttp || a.enableSocks) {
                    LanAuthSection(
                        hostConfig = host,
                        onApplyAuth = { updated ->
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onUpdateHost(updated)
                        },
                    )
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth().bringIntoViewRequester(tunBringIntoView),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "TUN MTU · ${a.tunMtu}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        Surface(
                            onClick = { updateAndroid { it.copy(tunMtu = (it.tunMtu - 100).coerceIn(1280, 9000)) } },
                            shape = RoundedCornerShape(9.dp),
                            color = ext.wellSurface,
                            border = BorderStroke(0.75.dp, ext.hairline),
                            modifier = Modifier.minimumInteractiveComponentSize(),
                        ) {
                            Text(
                                text = "-100",
                                style = NexusNumericStyles.monoBadge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            )
                        }
                        Surface(
                            onClick = { updateAndroid { it.copy(tunMtu = (it.tunMtu + 100).coerceIn(1280, 9000)) } },
                            shape = RoundedCornerShape(9.dp),
                            color = ext.wellSurface,
                            border = BorderStroke(0.75.dp, ext.hairline),
                            modifier = Modifier.minimumInteractiveComponentSize(),
                        ) {
                            Text(
                                text = "+100",
                                style = NexusNumericStyles.monoBadge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            )
                        }
                    }
                    val presetRows = if (largeFont) MTU_PRESETS.chunked(2) else listOf(MTU_PRESETS)
                    presetRows.forEach { rowPresets ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                            rowPresets.forEach { preset ->
                                val active = a.tunMtu == preset
                                Surface(
                                    onClick = { updateAndroid { it.copy(tunMtu = preset) } },
                                    shape = RoundedCornerShape(9.dp),
                                    color = if (active) MaterialTheme.colorScheme.primary else ext.wellSurface,
                                    border = if (!active) BorderStroke(0.75.dp, ext.hairline) else null,
                                    modifier = Modifier.weight(1f).minimumInteractiveComponentSize().heightIn(min = 48.dp),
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
                                            color = if (active) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = nxT("TUN 详细选项", "TUN Options"),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        Surface(
                            onClick = { showTunDetails = !showTunDetails },
                            shape = RoundedCornerShape(9.dp),
                            color = ext.wellSurface,
                            border = BorderStroke(0.75.dp, ext.hairline),
                            modifier = Modifier.minimumInteractiveComponentSize(),
                        ) {
                            Text(
                                text = if (showTunDetails) nxT("收起", "Hide") else nxT("详细调整", "Details"),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 5.dp),
                            )
                        }
                    }

                    AnimatedVisibility(visible = showTunDetails, enter = expandSpec, exit = shrinkSpec) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = ext.wellSurface,
                            border = BorderStroke(0.75.dp, ext.hairline),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                HostToggleItem(nxT("排除本应用", "Exclude self"), a.excludeSelfFromVpn) { v -> updateAndroid { it.copy(excludeSelfFromVpn = v) } }
                                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                                HostToggleItem(nxT("允许绕过 TUN", "Allow bypass TUN"), a.allowBypass) { v -> updateAndroid { it.copy(allowBypass = v) } }
                                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                                HostToggleItem(nxT("绕过局域网", "Bypass LAN"), a.bypassLan) { v -> updateAndroid { it.copy(bypassLan = v) } }
                                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                                HostToggleItem("IPv6", a.enableIpv6) { v -> updateAndroid { it.copy(enableIpv6 = v) } }
                                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                                HostToggleItem(nxT("系统 HTTP 代理", "System HTTP proxy"), a.appendHttpProxy) { v -> updateAndroid { it.copy(appendHttpProxy = v) } }
                                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                                TunAdvancedRoutingSection(
                                    host = a,
                                    onApplyExcludeCidrs = { cidrs -> updateAndroid { it.copy(routeExcludeCidrs = cidrs) } },
                                    onSelectUdpMapping = { m -> updateAndroid { it.copy(udpMapping = m) } },
                                    onSelectUdpFiltering = { f -> updateAndroid { it.copy(udpFiltering = f) } },
                                )
                            }
                        }
                    }
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    HostToggleItem(nxT("自动选择网卡", "Auto-detect interface"), c.autoDetectInterface) { v -> updateCommon { it.copy(autoDetectInterface = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem(nxT("进程识别", "Find process"), c.findProcess) { v -> updateCommon { it.copy(findProcess = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem(nxT("开机自启", "Start on boot"), a.autoStartOnBoot) { v -> updateAndroid { it.copy(autoStartOnBoot = v) } }
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)
                    HostToggleItem(nxT("息屏省电", "Doze power save"), a.dozePauseEnabled && a.screenOffPauseStats) { v ->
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
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .toggleable(
                value = checked,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(horizontal = 12.dp, vertical = 8.dp),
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
        Switch(checked = checked, onCheckedChange = null)
    }
}
