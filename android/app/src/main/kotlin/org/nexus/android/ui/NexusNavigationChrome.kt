package org.nexus.android.ui

import androidx.annotation.DrawableRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.PermanentDrawerSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

internal enum class NexusTab(val label: String, @param:DrawableRes val iconRes: Int) {
    OVERVIEW("概览", R.drawable.ic_nav_overview),
    PROXIES("代理", R.drawable.ic_nav_groups),
    ROUTING("路由", R.drawable.ic_rule),
    TRAFFIC("流量", R.drawable.ic_nav_connections),
    SETTINGS("设置", R.drawable.ic_nav_config),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NexusTopAppBar(
    showSplitTunnel: Boolean,
    perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    currentTab: NexusTab,
    windowSizeClass: NexusWindowSizeClass,
    heroState: HeroConnectionState,
    activeProfileName: String,
    scrollBehavior: TopAppBarScrollBehavior,
    onOpenConfig: () -> Unit,
    onCloseSplitTunnel: () -> Unit,
    onOpenQuickCommand: (() -> Unit)? = null,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    TopAppBar(
        scrollBehavior = scrollBehavior,
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
            scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
        ),
        navigationIcon = {
            if (showSplitTunnel) {
                IconButton(onClick = onCloseSplitTunnel) {
                    Icon(
                        painter = painterResource(R.drawable.ic_back),
                        contentDescription = "返回",
                    )
                }
            }
        },
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (!showSplitTunnel && windowSizeClass != NexusWindowSizeClass.EXPANDED) {
                    NexusPrismMark(modifier = Modifier.size(24.dp))
                }
                Text(
                    text = when {
                        showSplitTunnel -> when (perAppMode) {
                            AndroidPerAppMode.INCLUDE -> "分应用代理"
                            AndroidPerAppMode.EXCLUDE -> "分应用绕过"
                            AndroidPerAppMode.OFF -> "分应用控制"
                        }
                        windowSizeClass == NexusWindowSizeClass.EXPANDED -> currentTab.label
                        else -> "Nexus"
                    },
                    fontWeight = FontWeight.ExtraBold,
                )
            }
        },
        actions = {
            if (!showSplitTunnel) {
                Row(
                    modifier = Modifier.padding(end = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (onOpenQuickCommand != null) {
                        if (windowSizeClass == NexusWindowSizeClass.EXPANDED) {
                            Surface(
                                onClick = onOpenQuickCommand,
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                shape = RoundedCornerShape(10.dp),
                                color = ext.wellSurface,
                                border = BorderStroke(0.75.dp, ext.hairlineStrong),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Icon(painterResource(R.drawable.ic_search), "快捷搜索", Modifier.size(15.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                    Text("Ctrl+K", style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, softWrap = false)
                                }
                            }
                        } else {
                            IconButton(onClick = onOpenQuickCommand) {
                                Icon(painterResource(R.drawable.ic_search), "快捷搜索", Modifier.size(20.dp))
                            }
                        }
                    }
                    if (currentTab != NexusTab.OVERVIEW) {
                        val (pillBg, pillFg, pillLabel) = when (heroState) {
                            HeroConnectionState.CONNECTED -> Triple(ext.successContainer, ext.success, "已连接")
                            HeroConnectionState.STARTING -> Triple(ext.warningContainer, ext.warning, "连接中")
                            HeroConnectionState.DEGRADED -> Triple(ext.warningContainer, ext.warning, "波动")
                            HeroConnectionState.ERROR -> Triple(ext.dangerContainer, ext.danger, "异常")
                            HeroConnectionState.STANDBY -> Triple(ext.mutedContainer, ext.muted, "未连接")
                        }
                        StatusPill(
                            text = pillLabel,
                            containerColor = pillBg,
                            contentColor = pillFg,
                        )
                    }
                }
            }
        },
    )
}

@Composable
internal fun CompactBottomChrome(
    tabs: List<NexusTab>,
    selectedTab: Int,
    onSelectTab: (Int) -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    NavigationBar(
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 0.dp,
    ) {
        tabs.forEachIndexed { idx, tab ->
            NavigationBarItem(
                selected = selectedTab == idx,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectTab(idx)
                },
                icon = {
                    Icon(
                        painter = painterResource(tab.iconRes),
                        contentDescription = tab.label,
                        modifier = Modifier.size(22.dp),
                    )
                },
                label = { Text(tab.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            )
        }
    }
}

@Composable
internal fun MediumNavigationRail(
    tabs: List<NexusTab>,
    selectedTab: Int,
    showSplitTunnel: Boolean,
    running: Boolean,
    heroState: HeroConnectionState = if (running) HeroConnectionState.CONNECTED else HeroConnectionState.STANDBY,
    showQuickPower: Boolean = showSplitTunnel || selectedTab != NexusTab.OVERVIEW.ordinal,
    onSelectTab: (Int) -> Unit,
    onStartStop: () -> Unit,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val isStarting = heroState == HeroConnectionState.STARTING
    val isLive = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val (fabContainer, fabContent) = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.successContainer to ext.success
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warningContainer to ext.warning
        HeroConnectionState.ERROR -> ext.dangerContainer to ext.danger
        HeroConnectionState.STANDBY -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
    }

    NavigationRail(
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
        header = if (showQuickPower) {
            {
                FloatingActionButton(
                    onClick = {
                        if (!isStarting) {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onStartStop()
                        }
                    },
                    shape = RoundedCornerShape(16.dp),
                    containerColor = fabContainer,
                    contentColor = fabContent,
                    elevation = FloatingActionButtonDefaults.loweredElevation(defaultElevation = 0.dp),
                    modifier = Modifier.padding(top = 8.dp, bottom = 12.dp),
                ) {
                    if (isStarting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.2.dp,
                            color = fabContent,
                        )
                    } else {
                        Icon(
                            painter = painterResource(
                                if (heroState == HeroConnectionState.ERROR) {
                                    R.drawable.ic_refresh
                                } else {
                                    R.drawable.ic_power
                                },
                            ),
                            contentDescription = if (isLive) "断开" else "连接",
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            }
        } else null,
    ) {
        tabs.forEachIndexed { idx, tab ->
            NavigationRailItem(
                selected = !showSplitTunnel && selectedTab == idx,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectTab(idx)
                },
                icon = {
                    Icon(
                        painter = painterResource(tab.iconRes),
                        contentDescription = tab.label,
                        modifier = Modifier.size(22.dp),
                    )
                },
                label = { Text(tab.label) },
            )
        }
    }
}

@Composable
internal fun ExpandedDrawerContent(
    tabs: List<NexusTab>,
    selectedTab: Int,
    showSplitTunnel: Boolean,
    heroState: HeroConnectionState,
    downloadRateProvider: () -> Long,
    uploadRateProvider: () -> Long,
    showQuickPower: Boolean = true,
    onSelectTab: (Int) -> Unit,
    onStartStop: () -> Unit,
) {
    val ext = NexusTheme.colors
    val running = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    PermanentDrawerSheet(
        modifier = Modifier.width(236.dp),
        drawerContainerColor = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(
            modifier = Modifier.fillMaxHeight().padding(vertical = 12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp),
            ) {
                NexusPrismMark(modifier = Modifier.size(24.dp))
                Text(
                    text = "Nexus",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.ExtraBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            tabs.forEachIndexed { idx, tab ->
                NavigationDrawerItem(
                    label = { Text(tab.label, fontWeight = FontWeight.SemiBold) },
                    selected = !showSplitTunnel && selectedTab == idx,
                    onClick = { onSelectTab(idx) },
                    icon = {
                        Icon(
                            painter = painterResource(tab.iconRes),
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                    },
                    modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                )
            }
            Spacer(Modifier.weight(1f))
            if (showQuickPower) {
                HorizontalDivider(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                    color = ext.hairline,
                )
                Surface(
                    onClick = onStartStop,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp),
                    shape = RoundedCornerShape(12.dp),
                    color = ext.cardSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .background(if (running) ext.success else ext.muted, CircleShape),
                            )
                            Text(
                                text = if (running) "已连接" else "未连接",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        DrawerRateRow(
                            downloadRateProvider = downloadRateProvider,
                            uploadRateProvider = uploadRateProvider,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DrawerRateRow(
    downloadRateProvider: () -> Long,
    uploadRateProvider: () -> Long,
) {
    val ext = NexusTheme.colors
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = "↓ ${formatTrafficRate(downloadRateProvider())}",
            style = NexusNumericStyles.monoBadge,
            color = ext.telemetryDownload,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = "↑ ${formatTrafficRate(uploadRateProvider())}",
            style = NexusNumericStyles.monoBadge,
            color = ext.telemetryUpload,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
internal fun NexusPrismMark(modifier: Modifier = Modifier) {
    val isDark = NexusTheme.colors.isDark
    val scheme = MaterialTheme.colorScheme
    val primary = scheme.primary
    val secondary = scheme.secondary
    val primaryContainer = scheme.primaryContainer
    val onPrimaryContainer = scheme.onPrimaryContainer
    val onPrimary = scheme.onPrimary
    Box(
        modifier = modifier.drawWithCache {
            val (w, h) = size.width to size.height
            val apex = Offset(w * 0.50f, h * 0.06f)
            val left = Offset(w * 0.09f, h * 0.78f)
            val right = Offset(w * 0.91f, h * 0.78f)
            val center = Offset(w * 0.50f, h * 0.59f)
            val leftFacet = Path().apply { moveTo(apex.x, apex.y); lineTo(left.x, left.y); lineTo(center.x, center.y); close() }
            val rightFacet = Path().apply { moveTo(apex.x, apex.y); lineTo(center.x, center.y); lineTo(right.x, right.y); close() }
            val baseFacet = Path().apply { moveTo(left.x, left.y); lineTo(center.x, center.y); lineTo(right.x, right.y); lineTo(w * 0.50f, h * 0.96f); close() }
            val ridges = Path().apply { moveTo(apex.x, apex.y); lineTo(center.x, center.y); moveTo(left.x, left.y); lineTo(center.x, center.y); lineTo(right.x, right.y) }
            val glowCenter = Offset(w * 0.50f, h * 0.56f)
            val glowBrush = Brush.radialGradient(
                0.0f to primary.copy(alpha = if (isDark) 0.30f else 0.16f),
                0.65f to primaryContainer.copy(alpha = if (isDark) 0.14f else 0.08f),
                1.0f to Color.Transparent,
                center = glowCenter,
                radius = w * 0.62f,
            )
            val leftBrush = if (isDark) {
                Brush.linearGradient(listOf(onPrimaryContainer, primary), start = apex, end = left)
            } else {
                Brush.linearGradient(listOf(primary, secondary), start = apex, end = left)
            }
            val rightBrush = if (isDark) {
                Brush.linearGradient(listOf(primary, primaryContainer), start = apex, end = right)
            } else {
                Brush.linearGradient(listOf(primary.copy(alpha = 0.78f), primary), start = apex, end = right)
            }
            val baseBrush = if (isDark) {
                Brush.linearGradient(listOf(secondary, primaryContainer), start = left, end = right)
            } else {
                Brush.linearGradient(listOf(secondary, onPrimaryContainer), start = left, end = right)
            }
            val ridgeStroke = Stroke(width = 0.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            val ridgeColor = if (isDark) onPrimaryContainer.copy(alpha = 0.68f) else onPrimary.copy(alpha = 0.82f)
            onDrawBehind {
                drawCircle(brush = glowBrush, radius = w * 0.62f, center = glowCenter)
                drawPath(leftFacet, brush = leftBrush)
                drawPath(rightFacet, brush = rightBrush)
                drawPath(baseFacet, brush = baseBrush)
                drawPath(ridges, color = ridgeColor, style = ridgeStroke)
            }
        },
    )
}
