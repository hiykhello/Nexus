package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import org.nexus.android.ui.theme.NexusTheme

private val ROUTING_SUB_TABS = listOf("方案", "规则", "DNS")

/**
 * Tab 3 — Routing (`路由`): segmented switcher hosting `方案 | 规则 | DNS`.
 * 100% KDL-unaware normal flow.
 */
@Composable
fun RoutingScreen(
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    contentPadding: PaddingValues,
    onOpenDiagnostics: (() -> Unit)? = null,
    onProbeDomain: ((String) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val layoutDirection = LocalLayoutDirection.current
    val ext = NexusTheme.colors
    var subTab by rememberSaveable { mutableIntStateOf(0) }
    var feedback by remember { mutableStateOf("") }
    var showAddRuleModal by rememberSaveable { mutableStateOf(false) }

    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding() + 8.dp
    val bottomPad = contentPadding.calculateBottomPadding()

    Column(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding(),
    ) {
        SegmentedSubTabBar(
            tabs = ROUTING_SUB_TABS,
            selectedIndex = subTab,
            onSelect = { subTab = it },
            modifier = Modifier.padding(start = startPad, end = endPad, top = topPad, bottom = 6.dp),
        )

        if (feedback.isNotEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth().padding(start = startPad, end = endPad, top = 4.dp, bottom = 4.dp),
            ) {
                Text(
                    text = feedback,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
        }

        val listState = rememberLazyListState()
        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxSize(),
            contentPadding = PaddingValues(start = startPad, end = endPad, top = 6.dp, bottom = bottomPad + 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (subTab) {
                0 -> item(key = "routing_schemes", contentType = "routing_schemes") {
                    RoutingSchemesPane(
                        state = workspaceState,
                        actions = workspaceActions,
                        onFeedback = { feedback = it },
                    )
                }

                1 -> item(key = "routing_rules", contentType = "routing_rules") {
                    RoutingRulesPane(
                        state = workspaceState,
                        actions = workspaceActions,
                        onOpenAddRuleModal = { showAddRuleModal = true },
                        onOpenDiagnostics = onOpenDiagnostics,
                        onProbeDomain = onProbeDomain,
                        onFeedback = { feedback = it },
                    )
                }

                else -> item(key = "routing_dns", contentType = "routing_dns") {
                    DnsConfigurationCard(
                        state = workspaceState,
                        actions = workspaceActions,
                        onFeedback = { feedback = it },
                    )
                }
            }
        }
    }

    if (showAddRuleModal) {
        RuleDnsModalSheet(
            workspaceState = workspaceState,
            workspaceActions = workspaceActions,
            onResultFeedback = { feedback = it },
            onDismiss = { showAddRuleModal = false },
        )
    }
}
