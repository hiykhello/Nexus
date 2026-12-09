package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

private val LOG_LEVELS = listOf("trace", "error", "warn", "info", "debug")
private val CORE_LOG_LEVELS = listOf("off", "fatal", "error", "warn", "info", "debug", "trace")
internal val LOG_DOMAIN_OPTIONS = listOf(
    "all" to "全部",
    "core" to "core",
    "net" to "net",
    "tls" to "tls",
    "quic" to "quic",
    "dns" to "dns",
    "route" to "route",
    "tun" to "tun",
    "proxy" to "proxy",
    "control" to "control",
    "state" to "state",
)
private val LOG_TIMESTAMP_REGEX = Regex("^(\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,3})?)\\s+(.*)$")
private val LOG_LEVEL_TAG_REGEX = Regex("^\\[(fatal|error|warn|warning|info|debug|trace)]\\s*(.*)$", RegexOption.IGNORE_CASE)
private val LOG_DOMAIN_PREFIX_REGEX = Regex("^([a-zA-Z0-9_-]{2,20}):\\s+.*$")

internal fun logLineMatchesThreshold(lineLower: String, threshold: String): Boolean {
    val rank = when (threshold.trim().lowercase()) {
        "error" -> 4
        "warn", "warning" -> 3
        "info" -> 2
        "debug" -> 1
        else -> 0
    }
    if (rank <= 0) return true
    val entryRank = when {
        lineLower.contains("[fatal]") -> 5
        lineLower.contains("[error]") -> 4
        lineLower.contains("[warn]") || lineLower.contains("[warning]") -> 3
        lineLower.contains("[info]") -> 2
        lineLower.contains("[debug]") -> 1
        lineLower.contains("[trace]") -> 0
        else -> 2
    }
    return entryRank >= rank
}

/**
 * Extracts normalized log domain prefix (e.g. `dns`, `route`, `quic`, `core`, `control`)
 * from either `[level] domain: message` or `HH:mm:ss [level] domain: message`.
 */
fun parseLogDomain(raw: String): String {
    var rest = raw.trim()
    LOG_TIMESTAMP_REGEX.matchEntire(rest)?.let { rest = it.groupValues[2].trimStart() }
    LOG_LEVEL_TAG_REGEX.matchEntire(rest)?.let { rest = it.groupValues[2].trimStart() }
    LOG_TIMESTAMP_REGEX.matchEntire(rest)?.let { rest = it.groupValues[2].trimStart() }
    val domain = LOG_DOMAIN_PREFIX_REGEX.matchEntire(rest)?.groupValues?.get(1)?.lowercase().orEmpty()
    return when (domain) {
        "vpn" -> "tun"
        "outbound", "probe" -> "proxy"
        else -> domain
    }
}

@Composable
internal fun LogDomainFilterRow(
    selectedDomain: String,
    onSelectDomain: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    LazyRow(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        items(
            items = LOG_DOMAIN_OPTIONS,
            key = { it.first },
            contentType = { "log_domain_chip" },
        ) { (key, label) ->
            val selected = selectedDomain == key
            FilterChip(
                selected = selected,
                onClick = { onSelectDomain(key) },
                shape = RoundedCornerShape(999.dp),
                label = {
                    Text(
                        text = label,
                        style = if (key == "all") MaterialTheme.typography.labelMedium else NexusNumericStyles.monoBadge,
                        maxLines = 1,
                        softWrap = false,
                    )
                },
                colors = FilterChipDefaults.filterChipColors(
                    containerColor = ext.cardSurface,
                    labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    selectedContainerColor = MaterialTheme.colorScheme.primary,
                    selectedLabelColor = MaterialTheme.colorScheme.onPrimary,
                ),
                border = FilterChipDefaults.filterChipBorder(
                    enabled = true,
                    selected = selected,
                    borderColor = ext.hairline,
                    selectedBorderColor = Color.Transparent,
                ),
                modifier = Modifier.heightIn(min = 36.dp),
            )
        }
    }
}

@Composable
internal fun CoreLogLevelDropdownPill(
    currentLevel: String,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    onSelectLevel: (String) -> Unit,
) {
    Box {
        Surface(
            onClick = { onExpandedChange(!expanded) },
            modifier = Modifier.minimumInteractiveComponentSize(),
            shape = RoundedCornerShape(999.dp),
            color = MaterialTheme.colorScheme.primaryContainer,
        ) {
            Text(
                text = "${nxT("级别", "Core")}: ${currentLevel.uppercase()} ▾",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { onExpandedChange(false) },
            shape = RoundedCornerShape(12.dp),
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        ) {
            CORE_LOG_LEVELS.forEach { lvl ->
                val isSel = currentLevel.equals(lvl, ignoreCase = true)
                DropdownMenuItem(
                    text = {
                        Text(
                            text = lvl.uppercase(),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSel) FontWeight.Bold else FontWeight.Medium,
                            color = if (isSel) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                        )
                    },
                    onClick = { onSelectLevel(lvl) },
                )
            }
        }
    }
}

@Composable
internal fun LogLevelDropdownPill(
    selectedLevel: String,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    onSelectLevel: (String) -> Unit,
) {
    val ext = NexusTheme.colors
    val filterPrefix = nxT("筛选", "Filter")
    val (pillBg, pillFg, pillText) = when (selectedLevel) {
        "error" -> Triple(ext.dangerContainer, ext.danger, "$filterPrefix: ERROR ▾")
        "warn" -> Triple(ext.warningContainer, ext.warning, "$filterPrefix: WARN ▾")
        "info" -> Triple(ext.telemetryDownloadContainer, ext.telemetryDownload, "$filterPrefix: INFO ▾")
        "debug" -> Triple(ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant, "$filterPrefix: DEBUG ▾")
        else -> Triple(ext.insetSurface, MaterialTheme.colorScheme.onSurface, "$filterPrefix: ${nxT("全部", "ALL")} ▾")
    }

    Box {
        Surface(
            onClick = { onExpandedChange(!expanded) },
            modifier = Modifier.minimumInteractiveComponentSize(),
            shape = RoundedCornerShape(999.dp),
            color = pillBg,
        ) {
            Text(
                text = pillText,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = pillFg,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { onExpandedChange(false) },
            shape = RoundedCornerShape(12.dp),
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        ) {
            LOG_LEVELS.forEach { lvl ->
                val isSelected = selectedLevel == lvl
                val dotColor = when (lvl) {
                    "error" -> ext.danger
                    "warn" -> ext.warning
                    "info" -> ext.telemetryDownload
                    "debug" -> ext.muted
                    else -> MaterialTheme.colorScheme.primary
                }
                val itemLabel = if (lvl == "trace") "全部" else lvl.uppercase()
                DropdownMenuItem(
                    text = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(Modifier.size(7.dp).background(dotColor, CircleShape))
                            Text(
                                text = itemLabel,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    },
                    trailingIcon = if (isSelected) {
                        {
                            Icon(
                                painter = painterResource(R.drawable.ic_check),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    } else null,
                    onClick = { onSelectLevel(lvl) },
                )
            }
        }
    }
}

private data class ParsedLogEntry(
    val level: String,
    val timestamp: String,
    val message: String,
)

private fun parseLogEntry(raw: String): ParsedLogEntry {
    var rest = raw.trim()
    var timestamp = ""
    LOG_TIMESTAMP_REGEX.matchEntire(rest)?.let { m ->
        timestamp = m.groupValues[1]
        rest = m.groupValues[2].trimStart()
    }
    var level = "LOG"
    LOG_LEVEL_TAG_REGEX.matchEntire(rest)?.let { m ->
        level = when (m.groupValues[1].lowercase()) {
            "fatal" -> "FATAL"
            "error" -> "ERROR"
            "warn", "warning" -> "WARN"
            "info" -> "INFO"
            "debug" -> "DEBUG"
            "trace" -> "TRACE"
            else -> "LOG"
        }
        rest = m.groupValues[2]
    }
    if (timestamp.isEmpty()) {
        LOG_TIMESTAMP_REGEX.matchEntire(rest)?.let { m ->
            timestamp = m.groupValues[1]
            rest = m.groupValues[2].trimStart()
        }
    }
    return ParsedLogEntry(level = level, timestamp = timestamp, message = rest.ifEmpty { raw })
}

@Composable
internal fun LogLineRow(
    line: String,
    onCopy: ((String) -> Unit)? = null,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val parsed = remember(line) { parseLogEntry(line) }
    val (badgeBg, badgeFg, rowBg) = when (parsed.level) {
        "FATAL", "ERROR" -> Triple(ext.cardSurface, ext.danger, ext.dangerContainer)
        "WARN" -> Triple(ext.cardSurface, ext.warning, ext.warningContainer)
        "INFO" -> Triple(ext.telemetryDownloadContainer, ext.telemetryDownload, Color.Transparent)
        else -> Triple(ext.insetSurface, ext.muted, Color.Transparent)
    }
    val accentBar = when (parsed.level) {
        "FATAL", "ERROR" -> ext.danger
        "WARN" -> ext.warning
        "INFO" -> primary.copy(alpha = if (ext.isDark) 0.65f else 0.55f)
        else -> Color.Transparent
    }
    val hairline = ext.hairline
    val badgeBorder = when (parsed.level) {
        "FATAL", "ERROR" -> BorderStroke(0.75.dp, ext.danger.copy(alpha = 0.45f))
        "WARN" -> BorderStroke(0.75.dp, ext.warning.copy(alpha = 0.45f))
        else -> null
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onCopy != null) Modifier.heightIn(min = 44.dp) else Modifier)
            .background(rowBg)
            .drawBehind {
                if (accentBar != Color.Transparent) {
                    drawRect(color = accentBar, topLeft = Offset.Zero, size = Size(2.dp.toPx(), size.height))
                }
                val hPad = 14.dp.toPx()
                val stroke = 0.75.dp.toPx()
                drawRect(
                    color = hairline,
                    topLeft = Offset(hPad, size.height - stroke),
                    size = Size((size.width - hPad * 2f).coerceAtLeast(0f), stroke),
                )
            }
            .then(
                if (onCopy != null) Modifier.clickable(onClickLabel = "复制日志") { onCopy(line) }
                else Modifier,
            )
            .padding(horizontal = 14.dp, vertical = 7.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Surface(
            modifier = Modifier.widthIn(min = 44.dp),
            shape = RoundedCornerShape(6.dp),
            color = badgeBg,
            border = badgeBorder,
        ) {
            Text(
                text = parsed.level,
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.Bold,
                color = badgeFg,
                textAlign = TextAlign.Center,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            )
        }
        if (parsed.timestamp.isNotEmpty()) {
            Text(
                text = parsed.timestamp,
                style = NexusNumericStyles.monoBadge,
                color = ext.muted,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
        Text(
            text = parsed.message,
            style = NexusNumericStyles.codeBlock,
            color = if (parsed.level == "ERROR" || parsed.level == "FATAL") ext.danger else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        if (onCopy != null) {
            Icon(
                painter = painterResource(R.drawable.ic_copy),
                contentDescription = null,
                tint = ext.muted.copy(alpha = 0.65f),
                modifier = Modifier.padding(top = 2.dp).size(14.dp),
            )
        }
    }
}
