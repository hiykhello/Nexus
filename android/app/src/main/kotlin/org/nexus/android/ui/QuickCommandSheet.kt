package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.ui.theme.NexusTheme
import org.nexus.android.bridge.ignoreFailure

/**
 * Signature Move #2 — Quick Command & Inline Domain Diagnostic Sheet:
 * - `0ms` instant open & instant filtering (zero stagger/shimmer)
 * - Compact phone: `ModalBottomSheet`; Foldable/Tablet: centered `Dialog` (`max 560.dp`)
 * - Unified scrollable body (`weight(1f, fill = false)`) prevents IME / 200% font-scale clipping
 * - Cyclic `Up` / `Down` keyboard highlight + `Enter` execute + `Esc` dismiss
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun QuickCommandSheet(
    initialQuery: String,
    running: Boolean,
    outboundMode: String,
    groups: List<OutboundGroupSnapshot>,
    windowSizeClass: NexusWindowSizeClass,
    onDismiss: () -> Unit,
    onSwitchMode: (String) -> Unit,
    onSelectNode: (groupTag: String, memberName: String) -> Unit,
    onProbeAll: () -> Unit,
    onFlushFakeIp: () -> Unit,
    onClearCache: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onCreateRuleForHost: (host: String, action: String, outbound: String) -> Unit,
    onExplainRule: (suspend (target: String, routeMode: String) -> RuleExplainSummary?)? = null,
    onQueryDns: (suspend (host: String) -> DnsQueryResult)? = null,
    previewExplain: RuleExplainSummary? = null,
    previewDns: DnsQueryResult? = null,
) {
    val body: @Composable () -> Unit = {
        QuickCommandContent(
            initialQuery, running, outboundMode, groups, onDismiss, onSwitchMode,
            onSelectNode, onProbeAll, onFlushFakeIp, onClearCache, onOpenSplitTunnel,
            onCreateRuleForHost, onExplainRule, onQueryDns, previewExplain, previewDns,
        )
    }

    if (windowSizeClass == NexusWindowSizeClass.COMPACT) {
        val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
        ModalBottomSheet(
            onDismissRequest = onDismiss,
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
        ) { body() }
    } else {
        Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(0.75.dp, NexusTheme.colors.hairlineStrong),
                modifier = Modifier.padding(24.dp).widthIn(max = 560.dp).fillMaxWidth(),
            ) { body() }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun QuickCommandContent(
    initialQuery: String,
    running: Boolean,
    outboundMode: String,
    groups: List<OutboundGroupSnapshot>,
    onDismiss: () -> Unit,
    onSwitchMode: (String) -> Unit,
    onSelectNode: (groupTag: String, memberName: String) -> Unit,
    onProbeAll: () -> Unit,
    onFlushFakeIp: () -> Unit,
    onClearCache: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onCreateRuleForHost: (host: String, action: String, outbound: String) -> Unit,
    onExplainRule: (suspend (target: String, routeMode: String) -> RuleExplainSummary?)? = null,
    onQueryDns: (suspend (host: String) -> DnsQueryResult)? = null,
    previewExplain: RuleExplainSummary? = null,
    previewDns: DnsQueryResult? = null,
) {
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val focusRequester = remember { FocusRequester() }
    val listState = rememberLazyListState()

    var query by rememberSaveable(initialQuery) { mutableStateOf(initialQuery) }
    var diagLoading by remember { mutableStateOf(false) }
    var explainResult by remember(previewExplain) { mutableStateOf(previewExplain) }
    var dnsResult by remember(previewDns) { mutableStateOf(previewDns) }

    val isDomain = remember(query) { looksLikeDomainOrHost(query) }
    val diagHost = remember(query) { extractDiagnosticHost(query) }
    val nodeMatches = remember(groups, query) { filterCommandNodes(groups, query, limit = 10) }
    val matchedActions = remember(query, running, outboundMode) { filterQuickCommandActions(query, running, outboundMode) }
    val commandMode = query.trim().isEmpty() || query.trim().startsWith(">")

    val actionCount = if (commandMode) matchedActions.size else 0
    val totalSelectable = actionCount + nodeMatches.size
    var highlightedIndex by remember(query, actionCount, nodeMatches.size) {
        mutableIntStateOf(if (totalSelectable > 0) 0 else -1)
    }

    fun runAction(id: QuickCommandActionId) {
        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        when (id) {
            QuickCommandActionId.MODE_RULE -> onSwitchMode("rule")
            QuickCommandActionId.MODE_GLOBAL -> onSwitchMode("global")
            QuickCommandActionId.MODE_DIRECT -> onSwitchMode("direct")
            QuickCommandActionId.PROBE_ALL -> onProbeAll()
            QuickCommandActionId.FLUSH_FAKEIP -> onFlushFakeIp()
            QuickCommandActionId.CLEAR_CACHE -> onClearCache()
            QuickCommandActionId.SPLIT_TUNNEL -> onOpenSplitTunnel()
        }
        onDismiss()
    }

    fun executeHighlighted(): Boolean {
        if (totalSelectable <= 0) return false
        val idx = highlightedIndex.coerceIn(0, totalSelectable - 1)
        if (idx < actionCount) {
            runAction(matchedActions[idx].id)
            return true
        }
        val nodeIdx = idx - actionCount
        if (nodeIdx in nodeMatches.indices) {
            val match = nodeMatches[nodeIdx]
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            scope.launch { onSelectNode(match.groupTag, match.member.name); onDismiss() }
            return true
        }
        return false
    }

    LaunchedEffect(Unit) {
        if (previewExplain == null && previewDns == null) ignoreFailure { focusRequester.requestFocus() }
    }

    LaunchedEffect(highlightedIndex, isDomain, commandMode, nodeMatches.size) {
        val nodeOffset = highlightedIndex - actionCount
        if (nodeOffset in nodeMatches.indices) {
            val prefixItems = (if (isDomain) 1 else 0) + (if (commandMode) 1 else 0) + 1
            listState.scrollToItem(prefixItems + nodeOffset)
        }
    }

    LaunchedEffect(query, running, outboundMode, previewExplain, previewDns) {
        if (previewExplain != null || previewDns != null) return@LaunchedEffect
        explainResult = null
        dnsResult = null
        if (!isDomain) {
            diagLoading = false
            return@LaunchedEffect
        }
        diagLoading = true
        try {
            delay(220L)
            coroutineScope {
                val explainDeferred = async {
                    runCatching { onExplainRule?.invoke(normalizeExplainTarget(query), outboundMode) }
                        .onFailure { if (it is CancellationException) throw it }
                        .getOrNull()
                }
                val dnsDeferred = async {
                    if (!running) null else runCatching { onQueryDns?.invoke(diagHost) }
                        .onFailure { if (it is CancellationException) throw it }
                        .getOrNull()
                }
                explainResult = explainDeferred.await()
                dnsResult = dnsDeferred.await()
            }
        } finally {
            diagLoading = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .imePadding()
            .onPreviewKeyEvent { ev ->
                if (ev.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                when (ev.key) {
                    Key.Escape -> { onDismiss(); true }
                    Key.DirectionDown -> {
                        if (totalSelectable > 0) {
                            highlightedIndex = stepCyclicIndex(highlightedIndex, 1, totalSelectable)
                            true
                        } else false
                    }
                    Key.DirectionUp -> {
                        if (totalSelectable > 0) {
                            highlightedIndex = stepCyclicIndex(highlightedIndex, -1, totalSelectable)
                            true
                        } else false
                    }
                    Key.Enter, Key.NumPadEnter -> executeHighlighted()
                    else -> false
                }
            }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("搜索出站、域名或 > 命令", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_search), null, Modifier.size(18.dp)) },
                trailingIcon = {
                    if (query.isNotEmpty()) {
                        IconButton(onClick = { query = "" }) {
                            Icon(painterResource(R.drawable.ic_close), "清除", Modifier.size(18.dp))
                        }
                    }
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { executeHighlighted() }),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.weight(1f).focusRequester(focusRequester),
            )
            IconButton(onClick = onDismiss) {
                Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
            }
        }

        LazyColumn(
            state = listState,
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(bottom = 8.dp),
        ) {
            if (isDomain) {
                item(key = "domain_diag", contentType = "diag_card") {
                    DomainDiagnosticCard(
                        host = diagHost,
                        running = running,
                        loading = diagLoading,
                        explain = explainResult,
                        dns = dnsResult,
                        onFlushFakeIp = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onFlushFakeIp()
                            onDismiss()
                        },
                        onCreateRule = { action, outbound ->
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onCreateRuleForHost(diagHost, action, outbound)
                            onDismiss()
                        },
                    )
                }
            }

            if (commandMode) {
                item(key = "quick_actions", contentType = "quick_actions") {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("快捷操作", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (matchedActions.isNotEmpty()) {
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                                verticalArrangement = Arrangement.spacedBy(7.dp),
                            ) {
                                matchedActions.forEachIndexed { idx, spec ->
                                    CommandActionChip(
                                        label = spec.label,
                                        selected = spec.selected,
                                        highlighted = highlightedIndex == idx,
                                    ) { runAction(spec.id) }
                                }
                            }
                        } else {
                            Text(
                                text = "无匹配命令",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            if (nodeMatches.isNotEmpty()) {
                item(key = "nodes_header", contentType = "nodes_header") {
                    Text(
                        text = if (query.isBlank()) "切换出站" else "匹配出站 (${nodeMatches.size})",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                itemsIndexed(
                    items = nodeMatches,
                    key = { _, it -> "${it.groupTag}:${it.member.name}" },
                    contentType = { _, _ -> "node_match" },
                ) { idx, match ->
                    val globalIdx = actionCount + idx
                    QuickCommandNodeRow(
                        match = match,
                        highlighted = highlightedIndex == globalIdx,
                        showGroupPill = groups.size > 1,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            scope.launch { onSelectNode(match.groupTag, match.member.name); onDismiss() }
                        },
                    )
                }
            } else if (!isDomain && !commandMode) {
                item(key = "empty_match", contentType = "empty_match") {
                    Text(
                        text = "无匹配出站",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 8.dp),
                    )
                }
            }
        }
    }
}
