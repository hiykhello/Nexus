package org.nexus.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.interaction.DragInteraction
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.ui.theme.NexusTheme

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LogsScreen(
    logs: List<UiLogLine>,
    logSearch: String,
    onLogSearchChange: (String) -> Unit,
    logLevel: String,
    onLogLevelChange: (String) -> Unit,
    onRefreshLogs: () -> Unit,
    onShareLogs: (String) -> Unit,
    contentPadding: PaddingValues,
    running: Boolean = false,
    sseStreaming: Boolean = false,
    coreLogLevel: String = "info",
    onSetCoreLogLevel: (suspend (String) -> Boolean)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    var pauseAutoScroll by rememberSaveable { mutableStateOf(false) }
    var selectedDomain by rememberSaveable { mutableStateOf("all") }
    var levelMenuExpanded by remember { mutableStateOf(false) }
    var coreLevelMenuExpanded by remember { mutableStateOf(false) }
    var activeCoreLevel by rememberSaveable(coreLogLevel) { mutableStateOf(coreLogLevel) }
    var coreLevelNote by remember { mutableStateOf("") }
    var copyFeedbackNonce by remember { mutableIntStateOf(0) }
    val listState = rememberLazyListState()
    val isAtBottom by remember(listState) { derivedStateOf { !listState.canScrollForward } }
    var isUserDragging by remember { mutableStateOf(false) }

    val onCopyLogLine: (String) -> Unit = remember(context, haptic) {
        { text ->
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            context.getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("nexus-log", text))
            coreLevelNote = "已复制日志"
            copyFeedbackNonce++
        }
    }

    LaunchedEffect(copyFeedbackNonce) {
        if (copyFeedbackNonce > 0) {
            delay(2_000L)
            if (coreLevelNote == "已复制日志") coreLevelNote = ""
        }
    }

    val visibleLogs = remember(logs, logSearch, logLevel, selectedDomain) {
        val q = logSearch.trim().lowercase()
        val lvlFilter = if (logLevel == "trace") "" else "[$logLevel]"
        logs.filter { entry ->
            val lower = entry.text.lowercase()
            val levelMatches = lvlFilter.isEmpty() ||
                lower.contains(lvlFilter) ||
                (logLevel == "warn" && lower.contains("[warning]"))
            val domainMatches = selectedDomain == "all" || parseLogDomain(entry.text) == selectedDomain
            levelMatches && domainMatches && (q.isEmpty() || lower.contains(q))
        }
    }

    LaunchedEffect(listState) {
        listState.interactionSource.interactions.collect { interaction ->
            when (interaction) {
                is DragInteraction.Start -> isUserDragging = true
                is DragInteraction.Stop, is DragInteraction.Cancel -> {
                    isUserDragging = false
                    if (listState.canScrollForward) pauseAutoScroll = true
                }
            }
        }
    }

    LaunchedEffect(isUserDragging, isAtBottom) {
        if (isUserDragging && !isAtBottom) {
            pauseAutoScroll = true
        }
    }

    LaunchedEffect(visibleLogs.size, pauseAutoScroll) {
        if (!pauseAutoScroll && !isUserDragging && visibleLogs.isNotEmpty()) {
            listState.scrollToItem(visibleLogs.lastIndex)
        }
    }

    val layoutDirection = LocalLayoutDirection.current
    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding()
    val bottomPad = contentPadding.calculateBottomPadding()

    Column(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding()
            .padding(start = startPad, end = endPad, top = topPad),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = logSearch,
                onValueChange = onLogSearchChange,
                modifier = Modifier.weight(1f),
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                placeholder = { Text("搜索…") },
                leadingIcon = {
                    Icon(
                        painter = painterResource(R.drawable.ic_search),
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                },
                trailingIcon = {
                    if (logSearch.isNotEmpty()) {
                        IconButton(onClick = { onLogSearchChange("") }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_close),
                                contentDescription = "清除",
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                },
            )
            FilledTonalIconButton(
                onClick = { pauseAutoScroll = !pauseAutoScroll },
                colors = if (pauseAutoScroll) {
                    IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = ext.warningContainer,
                        contentColor = ext.warning,
                    )
                } else {
                    IconButtonDefaults.filledTonalIconButtonColors()
                },
            ) {
                Icon(
                    painter = painterResource(if (pauseAutoScroll) R.drawable.ic_play else R.drawable.ic_pause),
                    contentDescription = if (pauseAutoScroll) "恢复自动跟随" else "暂停自动跟随",
                    modifier = Modifier.size(18.dp),
                )
            }
            FilledTonalIconButton(onClick = onRefreshLogs) {
                Icon(
                    painter = painterResource(R.drawable.ic_refresh),
                    contentDescription = "刷新",
                    modifier = Modifier.size(20.dp),
                )
            }
            FilledTonalIconButton(
                enabled = visibleLogs.isNotEmpty(),
                onClick = { onShareLogs(visibleLogs.joinToString("\n") { it.text }) },
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_share),
                    contentDescription = "导出",
                    modifier = Modifier.size(20.dp),
                )
            }
        }

        LogDomainFilterRow(
            selectedDomain = selectedDomain,
            onSelectDomain = { selectedDomain = it },
        )

        if (coreLevelNote.isNotEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = coreLevelNote,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
        }

        if (visibleLogs.isEmpty()) {
            val hasFilter = logLevel != "trace" || selectedDomain != "all" || logSearch.isNotEmpty()
            EmptyStateCard(
                title = if (!hasFilter) "暂无日志" else "无匹配日志",
                iconRes = R.drawable.ic_nav_logs,
                actionLabel = if (!hasFilter) "刷新" else "重置筛选",
                onAction = {
                    if (!hasFilter) onRefreshLogs()
                    else {
                        onLogLevelChange("trace")
                        selectedDomain = "all"
                        onLogSearchChange("")
                    }
                },
            )
        } else {
            Surface(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = ext.cardSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
            ) {
                Column(modifier = Modifier.fillMaxSize()) {
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        itemVerticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "运行日志",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                softWrap = false,
                            )
                            StatusPill(
                                text = "${visibleLogs.size}",
                                containerColor = ext.wellSurface,
                                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                mono = true,
                            )
                        }
                        if (running && onSetCoreLogLevel != null) {
                            CoreLogLevelDropdownPill(
                                currentLevel = activeCoreLevel,
                                expanded = coreLevelMenuExpanded,
                                onExpandedChange = { coreLevelMenuExpanded = it },
                                onSelectLevel = { lvl ->
                                    coreLevelMenuExpanded = false
                                    scope.launch {
                                        val ok = onSetCoreLogLevel(lvl)
                                        if (ok) {
                                            activeCoreLevel = lvl
                                            coreLevelNote = "日志级别: ${lvl.uppercase()}"
                                        } else {
                                            coreLevelNote = "级别切换失败"
                                        }
                                    }
                                },
                            )
                        }
                        LogLevelDropdownPill(
                            selectedLevel = logLevel,
                            expanded = levelMenuExpanded,
                            onExpandedChange = { levelMenuExpanded = it },
                            onSelectLevel = { lvl ->
                                levelMenuExpanded = false
                                onLogLevelChange(lvl)
                            },
                        )
                        if ((!isAtBottom || pauseAutoScroll) && visibleLogs.isNotEmpty()) {
                            Surface(
                                onClick = {
                                    pauseAutoScroll = false
                                    scope.launch { listState.scrollToItem(visibleLogs.lastIndex) }
                                },
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                shape = RoundedCornerShape(999.dp),
                                color = MaterialTheme.colorScheme.primaryContainer,
                            ) {
                                Text(
                                    text = "跳至最新",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    maxLines = 1,
                                    softWrap = false,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }

                    LazyColumn(
                        state = listState,
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        contentPadding = PaddingValues(
                            start = 12.dp,
                            end = 12.dp,
                            top = 2.dp,
                            bottom = bottomPad + 14.dp,
                        ),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        items(
                            items = visibleLogs,
                            key = { it.seq },
                            contentType = { "log_line" },
                        ) { entry ->
                            LogLineRow(line = entry.text, onCopy = onCopyLogLine)
                        }
                    }
                }
            }
        }
    }
}
