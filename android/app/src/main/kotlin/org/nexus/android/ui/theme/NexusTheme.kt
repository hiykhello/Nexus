package org.nexus.android.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import org.nexus.android.bridge.workspace.AndroidThemePreset

/**
 * Sage-Neutral Material 3 Adaptive border-first surface hierarchy:
 * - Light: `#F5F6F5` canvas -> `#FFFFFF` `16dp` cards -> `#F0F2F1` well -> `#E6E9E8` inset
 * - Dark: `#111413` canvas -> `#181C1B` `16dp` cards -> `#202524` well -> `#272D2B` inset
 * - Distinct dual-channel telemetry (Blue RX download + Emerald TX upload) & WCAG 2.1 AA contrast
 */
@Immutable
data class NexusExtendedColors(
    val isDark: Boolean,
    val success: Color,
    val successContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val slow: Color,
    val slowContainer: Color,
    val danger: Color,
    val dangerContainer: Color,
    val muted: Color,
    val mutedContainer: Color,
    val telemetryDownload: Color,
    val telemetryDownloadContainer: Color,
    val telemetryUpload: Color,
    val telemetryUploadContainer: Color,
    val protocolQuic: Color,
    val protocolQuicContainer: Color,
    val protocolTls: Color,
    val protocolTlsContainer: Color,
    val ruleVermilion: Color,
    val ruleVermilionContainer: Color,
    val hairline: Color,
    val hairlineStrong: Color,
    val cardSurface: Color,
    val wellSurface: Color,
    val insetSurface: Color,
    val surfaceAlpha: Float = 1.0f,
)

internal val ObsidianExtendedBase = NexusExtendedColors(
    isDark = true,
    success = Color(0xFF34D399),
    successContainer = Color(0xFF0F2B22),
    warning = Color(0xFFFBBF24),
    warningContainer = Color(0xFF332613),
    slow = Color(0xFFFB923C),
    slowContainer = Color(0xFF382012),
    danger = Color(0xFFF87171),
    dangerContainer = Color(0xFF381A1F),
    muted = Color(0xFFA2AEA9),
    mutedContainer = Color(0xFF202524),
    telemetryDownload = Color(0xFF60A5FA),
    telemetryDownloadContainer = Color(0xFF1A2842),
    telemetryUpload = Color(0xFF34D399),
    telemetryUploadContainer = Color(0xFF0F2B22),
    protocolQuic = Color(0xFFFBBF24),
    protocolQuicContainer = Color(0xFF332613),
    protocolTls = Color(0xFF60A5FA),
    protocolTlsContainer = Color(0xFF1A2842),
    ruleVermilion = Color(0xFFFBBF24),
    ruleVermilionContainer = Color(0xFF332613),
    hairline = Color(0xFF2A302E),
    hairlineStrong = Color(0xFF65716D),
    cardSurface = Color(0xFF181C1B),
    wellSurface = Color(0xFF202524),
    insetSurface = Color(0xFF272D2B),
)

internal val StudioAmberExtendedBase = ObsidianExtendedBase.copy(
    muted = Color(0xFFB5ABA0),
    mutedContainer = Color(0xFF25201B),
    telemetryDownload = Color(0xFF60A5FA),
    telemetryDownloadContainer = Color(0xFF1A2842),
    telemetryUpload = Color(0xFF34D399),
    telemetryUploadContainer = Color(0xFF0F2B22),
    hairline = Color(0xFF2F2922),
    hairlineStrong = Color(0xFF73685C),
    cardSurface = Color(0xFF1C1916),
    wellSurface = Color(0xFF25201B),
    insetSurface = Color(0xFF302A23),
)

internal val PaperExtendedBase = NexusExtendedColors(
    isDark = false,
    success = Color(0xFF047857),
    successContainer = Color(0xFFDCFCE7),
    warning = Color(0xFFA14807),
    warningContainer = Color(0xFFFEF3C7),
    slow = Color(0xFFC2410C),
    slowContainer = Color(0xFFFFEDD5),
    danger = Color(0xFFB91C1C),
    dangerContainer = Color(0xFFFEE2E2),
    muted = Color(0xFF4E5855),
    mutedContainer = Color(0xFFF0F2F1),
    telemetryDownload = Color(0xFF1D4ED8),
    telemetryDownloadContainer = Color(0xFFE4ECFF),
    telemetryUpload = Color(0xFF047857),
    telemetryUploadContainer = Color(0xFFDCFCE7),
    protocolQuic = Color(0xFFA14807),
    protocolQuicContainer = Color(0xFFFEF3C7),
    protocolTls = Color(0xFF1D4ED8),
    protocolTlsContainer = Color(0xFFE4ECFF),
    ruleVermilion = Color(0xFFA14807),
    ruleVermilionContainer = Color(0xFFFEF3C7),
    hairline = Color(0xFFE4E7E6),
    hairlineStrong = Color(0xFF87918E),
    cardSurface = Color(0xFFFFFFFF),
    wellSurface = Color(0xFFF0F2F1),
    insetSurface = Color(0xFFE6E9E8),
)

private fun deriveExtendedColors(
    colorScheme: ColorScheme,
    darkTheme: Boolean,
    amberBase: Boolean = false,
    surfaceAlpha: Float = 1.0f,
): NexusExtendedColors {
    val alpha = surfaceAlpha.coerceIn(0.50f, 1.0f)
    val base = when {
        !darkTheme -> PaperExtendedBase
        amberBase -> StudioAmberExtendedBase
        else -> ObsidianExtendedBase
    }
    val rawCard = colorScheme.surfaceContainerLow
    val cardWithAlpha = if (alpha < 0.995f) rawCard.copy(alpha = alpha) else rawCard
    val wellWithAlpha = if (alpha < 0.995f) colorScheme.surfaceContainerHigh.copy(alpha = alpha) else colorScheme.surfaceContainerHigh
    val insetWithAlpha = if (alpha < 0.995f) colorScheme.surfaceContainerHighest.copy(alpha = alpha) else colorScheme.surfaceContainerHighest

    return base.copy(
        cardSurface = cardWithAlpha,
        wellSurface = wellWithAlpha,
        insetSurface = insetWithAlpha,
        hairline = colorScheme.outlineVariant,
        hairlineStrong = colorScheme.outline,
        surfaceAlpha = alpha,
    )
}

val LocalNexusExtendedColors = staticCompositionLocalOf { PaperExtendedBase }

internal val ObsidianDarkColorScheme = darkColorScheme(
    primary = Color(0xFF7AB0A5),
    onPrimary = Color(0xFF0D201D),
    primaryContainer = Color(0xFF223834),
    onPrimaryContainer = Color(0xFFD7ECE7),
    secondary = Color(0xFF8CB8AF),
    onSecondary = Color(0xFF0E211D),
    secondaryContainer = Color(0xFF202524),
    onSecondaryContainer = Color(0xFFE3EAE8),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF042217),
    background = Color(0xFF111413),
    onBackground = Color(0xFFF2F4F3),
    surface = Color(0xFF111413),
    onSurface = Color(0xFFF2F4F3),
    surfaceVariant = Color(0xFF202524),
    onSurfaceVariant = Color(0xFFA2AEA9),
    surfaceContainerLowest = Color(0xFF0C0F0E),
    surfaceContainerLow = Color(0xFF181C1B),
    surfaceContainer = Color(0xFF111413),
    surfaceContainerHigh = Color(0xFF202524),
    surfaceContainerHighest = Color(0xFF272D2B),
    outline = Color(0xFF65716D),
    outlineVariant = Color(0xFF2A302E),
    error = Color(0xFFF87171),
    onError = Color(0xFF3B0813),
    errorContainer = Color(0xFF381C21),
    onErrorContainer = Color(0xFFFECACA),
)

internal val PaperLightColorScheme = lightColorScheme(
    primary = Color(0xFF4F6F69),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE3ECEA),
    onPrimaryContainer = Color(0xFF1F3A35),
    secondary = Color(0xFF3D5C56),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE3ECEA),
    onSecondaryContainer = Color(0xFF1F3A35),
    tertiary = Color(0xFF15803D),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF5F6F5),
    onBackground = Color(0xFF181C1B),
    surface = Color(0xFFF5F6F5),
    onSurface = Color(0xFF181C1B),
    surfaceVariant = Color(0xFFF0F2F1),
    onSurfaceVariant = Color(0xFF4E5855),
    surfaceContainerLowest = Color(0xFFECEFED),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFF5F6F5),
    surfaceContainerHigh = Color(0xFFF0F2F1),
    surfaceContainerHighest = Color(0xFFE6E9E8),
    outline = Color(0xFF87918E),
    outlineVariant = Color(0xFFE4E7E6),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
)

internal val StudioAmberDarkColorScheme = darkColorScheme(
    primary = Color(0xFFF59E0B),
    onPrimary = Color(0xFF17120A),
    primaryContainer = Color(0xFF3D2A0F),
    onPrimaryContainer = Color(0xFFFDE68A),
    secondary = Color(0xFFFBBF24),
    onSecondary = Color(0xFF1A140B),
    secondaryContainer = Color(0xFF25201B),
    onSecondaryContainer = Color(0xFFF5EFE6),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF052218),
    background = Color(0xFF141210),
    onBackground = Color(0xFFF5EFE6),
    surface = Color(0xFF141210),
    onSurface = Color(0xFFF5EFE6),
    surfaceVariant = Color(0xFF25201B),
    onSurfaceVariant = Color(0xFFB5ABA0),
    surfaceContainerLowest = Color(0xFF0F0D0B),
    surfaceContainerLow = Color(0xFF1C1916),
    surfaceContainer = Color(0xFF141210),
    surfaceContainerHigh = Color(0xFF25201B),
    surfaceContainerHighest = Color(0xFF302A23),
    outline = Color(0xFF73685C),
    outlineVariant = Color(0xFF2F2922),
    error = Color(0xFFF87171),
    onError = Color(0xFF3B0813),
    errorContainer = Color(0xFF381C21),
    onErrorContainer = Color(0xFFFECACA),
)

fun resolveEffectiveDarkTheme(
    preset: AndroidThemePreset,
    systemDark: Boolean,
): Boolean = when (preset) {
    AndroidThemePreset.SYSTEM -> systemDark
    AndroidThemePreset.OBSIDIAN, AndroidThemePreset.STUDIO_AMBER -> true
    AndroidThemePreset.PAPER -> false
}

object NexusTheme {
    val colors: NexusExtendedColors
        @Composable
        get() = LocalNexusExtendedColors.current
}

@Composable
fun NexusTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    themePreset: AndroidThemePreset = AndroidThemePreset.SYSTEM,
    dynamicColor: Boolean = false,
    surfaceAlpha: Float = 1.0f,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val effectiveDark = resolveEffectiveDarkTheme(themePreset, darkTheme)
    val dynamicActive = dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val useAmberBase = !dynamicActive && themePreset == AndroidThemePreset.STUDIO_AMBER
    val clampedAlpha = surfaceAlpha.coerceIn(0.50f, 1.0f)
    val rawScheme = remember(dynamicActive, effectiveDark, themePreset, context) {
        when {
            dynamicActive -> {
                if (effectiveDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
            }
            themePreset == AndroidThemePreset.STUDIO_AMBER -> StudioAmberDarkColorScheme
            effectiveDark -> ObsidianDarkColorScheme
            else -> PaperLightColorScheme
        }
    }
    val colorScheme = remember(rawScheme, clampedAlpha) {
        if (clampedAlpha < 0.995f) {
            rawScheme.copy(
                surfaceContainer = rawScheme.surfaceContainer.copy(alpha = clampedAlpha),
                surfaceContainerLow = rawScheme.surfaceContainerLow.copy(alpha = clampedAlpha),
                surfaceContainerHigh = rawScheme.surfaceContainerHigh.copy(alpha = clampedAlpha),
            )
        } else rawScheme
    }
    val extendedColors = remember(colorScheme, effectiveDark, useAmberBase, clampedAlpha) {
        deriveExtendedColors(
            colorScheme = colorScheme,
            darkTheme = effectiveDark,
            amberBase = useAmberBase,
            surfaceAlpha = clampedAlpha,
        )
    }

    CompositionLocalProvider(LocalNexusExtendedColors provides extendedColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = NexusTypography,
            content = content,
        )
    }
}
