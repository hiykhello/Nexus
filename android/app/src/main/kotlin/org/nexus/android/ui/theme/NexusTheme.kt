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
 * FlClash-inspired Material You Adaptive surface hierarchy:
 * - Light: soft neutral `#F2F3F7` page ground -> crisp `#FFFFFF` `26dp` Bento cards -> `#F1F3F8` inner tonal blocks
 * - Dark: warm-neutral `#111318` page ground -> elevated `#1A1D24` Bento cards -> `#22262F` inner tonal blocks
 * - Restrained monochrome/analogous telemetry (`#3B6EF6`/`#7AA2FF` down, `#6366F1`/`#A5B4FC` up) & calm emerald status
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
    muted = Color(0xFF9BA4B6),
    mutedContainer = Color(0xFF22262F),
    telemetryDownload = Color(0xFF7AA2FF),
    telemetryDownloadContainer = Color(0xFF1B2742),
    telemetryUpload = Color(0xFFA5B4FC),
    telemetryUploadContainer = Color(0xFF232645),
    protocolQuic = Color(0xFFFBBF24),
    protocolQuicContainer = Color(0xFF332613),
    protocolTls = Color(0xFF7AA2FF),
    protocolTlsContainer = Color(0xFF1B2742),
    ruleVermilion = Color(0xFFFBBF24),
    ruleVermilionContainer = Color(0xFF332613),
    hairline = Color(0xFF242833),
    hairlineStrong = Color(0xFF363C4C),
    cardSurface = Color(0xFF1A1D24),
    wellSurface = Color(0xFF22262F),
    insetSurface = Color(0xFF2A2F3A),
)

internal val StudioAmberExtendedBase = ObsidianExtendedBase.copy(
    muted = Color(0xFFB0A698),
    mutedContainer = Color(0xFF26221D),
    telemetryDownload = Color(0xFFF59E0B),
    telemetryDownloadContainer = Color(0xFF362813),
    telemetryUpload = Color(0xFFFCD34D),
    telemetryUploadContainer = Color(0xFF332A16),
    hairline = Color(0xFF292520),
    hairlineStrong = Color(0xFF423A31),
    cardSurface = Color(0xFF1D1A17),
    wellSurface = Color(0xFF26221D),
    insetSurface = Color(0xFF302B24),
)

internal val PaperExtendedBase = NexusExtendedColors(
    isDark = false,
    success = Color(0xFF047857),
    successContainer = Color(0xFFDCFCE7),
    warning = Color(0xFFB45309),
    warningContainer = Color(0xFFFEF3C7),
    slow = Color(0xFFC2410C),
    slowContainer = Color(0xFFFFEDD5),
    danger = Color(0xFFB91C1C),
    dangerContainer = Color(0xFFFEE2E2),
    muted = Color(0xFF505868),
    mutedContainer = Color(0xFFF1F3F8),
    telemetryDownload = Color(0xFF1D4ED8),
    telemetryDownloadContainer = Color(0xFFE4ECFF),
    telemetryUpload = Color(0xFF4F46E5),
    telemetryUploadContainer = Color(0xFFE8E9FF),
    protocolQuic = Color(0xFFB45309),
    protocolQuicContainer = Color(0xFFFEF3C7),
    protocolTls = Color(0xFF1D4ED8),
    protocolTlsContainer = Color(0xFFE4ECFF),
    ruleVermilion = Color(0xFFB45309),
    ruleVermilionContainer = Color(0xFFFEF3C7),
    hairline = Color(0xFFE8EAF2),
    hairlineStrong = Color(0xFFD2D7E5),
    cardSurface = Color(0xFFFFFFFF),
    wellSurface = Color(0xFFF1F3F8),
    insetSurface = Color(0xFFE7EAF2),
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
    primary = Color(0xFF7AA2FF),
    onPrimary = Color(0xFF0A193A),
    primaryContainer = Color(0xFF1F2E4F),
    onPrimaryContainer = Color(0xFFDCE6FF),
    secondary = Color(0xFFA5B4FC),
    onSecondary = Color(0xFF141936),
    secondaryContainer = Color(0xFF22262F),
    onSecondaryContainer = Color(0xFFE4E7EF),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF042217),
    background = Color(0xFF111318),
    onBackground = Color(0xFFF3F5F8),
    surface = Color(0xFF111318),
    onSurface = Color(0xFFF3F5F8),
    surfaceVariant = Color(0xFF22262F),
    onSurfaceVariant = Color(0xFF969FB2),
    surfaceContainerLowest = Color(0xFF0C0E12),
    surfaceContainerLow = Color(0xFF1A1D24),
    surfaceContainer = Color(0xFF111318),
    surfaceContainerHigh = Color(0xFF22262F),
    surfaceContainerHighest = Color(0xFF2A2F3A),
    outline = Color(0xFF363C4C),
    outlineVariant = Color(0xFF242833),
    error = Color(0xFFF87171),
    onError = Color(0xFF3B0813),
    errorContainer = Color(0xFF381C21),
    onErrorContainer = Color(0xFFFECACA),
)

internal val PaperLightColorScheme = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE4ECFF),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF6366F1),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE4ECFF),
    onSecondaryContainer = Color(0xFF1E3A8A),
    tertiary = Color(0xFF15803D),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF2F3F7),
    onBackground = Color(0xFF14171F),
    surface = Color(0xFFF2F3F7),
    onSurface = Color(0xFF14171F),
    surfaceVariant = Color(0xFFF1F3F8),
    onSurfaceVariant = Color(0xFF565F70),
    surfaceContainerLowest = Color(0xFFECEEF4),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFF2F3F7),
    surfaceContainerHigh = Color(0xFFF1F3F8),
    surfaceContainerHighest = Color(0xFFE7EAF2),
    outline = Color(0xFFD2D7E5),
    outlineVariant = Color(0xFFE8EAF2),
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
    secondaryContainer = Color(0xFF26221D),
    onSecondaryContainer = Color(0xFFF0EAE0),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF052218),
    background = Color(0xFF141210),
    onBackground = Color(0xFFF5F1E8),
    surface = Color(0xFF141210),
    onSurface = Color(0xFFF5F1E8),
    surfaceVariant = Color(0xFF26221D),
    onSurfaceVariant = Color(0xFFB5ABA0),
    surfaceContainerLowest = Color(0xFF0F0D0B),
    surfaceContainerLow = Color(0xFF1D1A17),
    surfaceContainer = Color(0xFF141210),
    surfaceContainerHigh = Color(0xFF26221D),
    surfaceContainerHighest = Color(0xFF302B24),
    outline = Color(0xFF423A31),
    outlineVariant = Color(0xFF292520),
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
