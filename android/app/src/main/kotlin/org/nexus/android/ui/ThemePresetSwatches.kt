package org.nexus.android.ui

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberSliderState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.workspace.AndroidAppLanguage
import org.nexus.android.bridge.workspace.AndroidThemePreset
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme
import kotlin.math.roundToInt

/**
 * Clean Material 3 theme segmented control (`跟随系统 | 浅色 | 深色 | 琥珀`) paired with
 * language selector (`跟随系统 | 中文 | EN`), continuous `surfaceAlpha` (`50%..100%`) slider,
 * and API 31+ Material You Dynamic Color toggle.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ThemePresetSwatches(
    selectedPreset: AndroidThemePreset,
    dynamicColor: Boolean,
    surfaceAlpha: Float = 1.0f,
    appLanguage: AndroidAppLanguage = AndroidAppLanguage.SYSTEM,
    onSelectPreset: (AndroidThemePreset) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onChangeSurfaceAlpha: (Float) -> Unit = {},
    onSelectLanguage: ((AndroidAppLanguage) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val largeFont = LocalDensity.current.fontScale >= 1.5f
    val supportsDynamic = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val themeOptions = listOf(
        AndroidThemePreset.SYSTEM.wire to nxT("跟随系统", "System"),
        AndroidThemePreset.PAPER.wire to nxT("浅色", "Light"),
        AndroidThemePreset.OBSIDIAN.wire to nxT("深色", "Dark"),
        AndroidThemePreset.STUDIO_AMBER.wire to nxT("琥珀", "Amber"),
    )
    val languageOptions = listOf(
        AndroidAppLanguage.SYSTEM.wire to nxT("跟随系统", "System"),
        AndroidAppLanguage.ZH.wire to "中文",
        AndroidAppLanguage.EN.wire to "English",
    )
    val clampedSavedAlpha = surfaceAlpha.coerceIn(0.50f, 1.0f)
    val sliderState = rememberSliderState(value = clampedSavedAlpha, trackRange = 0.50f..1.0f)
    var lastSteppedAlpha by remember(clampedSavedAlpha) { mutableFloatStateOf(clampedSavedAlpha) }
    LaunchedEffect(clampedSavedAlpha) {
        if (sliderState.value != clampedSavedAlpha) sliderState.value = clampedSavedAlpha
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = nxT("主题", "Theme"),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (largeFont) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    themeOptions.chunked(2).forEach { pair ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            pair.forEach { (wire, label) ->
                                val isSel = selectedPreset.wire == wire
                                val scheme = MaterialTheme.colorScheme
                                Surface(
                                    onClick = {
                                        if (!isSel) {
                                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                            onSelectPreset(AndroidThemePreset.fromWire(wire))
                                        }
                                    },
                                    shape = RoundedCornerShape(9.dp),
                                    color = if (isSel) scheme.primaryContainer else ext.wellSurface,
                                    border = if (isSel) BorderStroke(1.dp, scheme.primary.copy(alpha = 0.55f)) else BorderStroke(0.75.dp, ext.hairline),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .semantics { this.selected = isSel },
                                ) {
                                    Box(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Text(
                                            text = label,
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = if (isSel) FontWeight.Bold else FontWeight.Medium,
                                            color = if (isSel) scheme.onPrimaryContainer else scheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                OpticalSegmentedControl(
                    options = themeOptions,
                    selectedKey = selectedPreset.wire,
                    onSelect = { key -> onSelectPreset(AndroidThemePreset.fromWire(key)) },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        if (onSelectLanguage != null) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = nxT("语言", "Language"),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OpticalSegmentedControl(
                    options = languageOptions,
                    selectedKey = appLanguage.wire,
                    onSelect = { key -> onSelectLanguage(AndroidAppLanguage.fromWire(key)) },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = ext.wellSurface,
            border = BorderStroke(0.75.dp, ext.hairline),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = nxT("透明度", "Surface Opacity"),
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "${(sliderState.value * 100f).roundToInt()}%",
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Slider(
                        state = sliderState,
                        onValueChange = { raw ->
                            val stepped = ((raw * 20f).roundToInt() / 20f).coerceIn(0.50f, 1.0f)
                            sliderState.value = stepped
                            if (stepped != lastSteppedAlpha) {
                                lastSteppedAlpha = stepped
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            }
                        },
                        onValueChangeFinished = {
                            if (sliderState.value != clampedSavedAlpha) {
                                onChangeSurfaceAlpha(sliderState.value)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(horizontal = 12.dp), color = ext.hairline)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .toggleable(
                            value = dynamicColor && supportsDynamic,
                            enabled = supportsDynamic,
                            role = Role.Switch,
                            onValueChange = onToggleDynamicColor,
                        )
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = nxT("动态取色", "Dynamic Color"),
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (!supportsDynamic) {
                            Text(
                                text = nxT("仅 Android 12+", "Android 12+ only"),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                    }
                    Switch(
                        checked = dynamicColor && supportsDynamic,
                        enabled = supportsDynamic,
                        onCheckedChange = null,
                    )
                }
            }
        }
    }
}
