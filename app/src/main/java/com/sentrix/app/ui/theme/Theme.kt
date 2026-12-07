package com.sentrix.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.shape.RoundedCornerShape

@Immutable
data class ThreatBadgePalette(
    val accent: Color,
    val container: Color,
    val onContainer: Color,
    val border: Color
)

@Immutable
data class SentrixExtendedColors(
    val elevatedCard: Color,
    val subtleBorder: Color,
    val electricGlow: Color,
    val lowRisk: ThreatBadgePalette,
    val mediumRisk: ThreatBadgePalette,
    val highRisk: ThreatBadgePalette,
    val unknownRisk: ThreatBadgePalette
)

private val DefaultSentrixExtendedColors = SentrixExtendedColors(
    elevatedCard = SentrixSurfaceContainer,
    subtleBorder = SentrixOutlineVariant,
    electricGlow = SentrixElectricBlue.copy(alpha = 0.22f),
    lowRisk = ThreatBadgePalette(
        accent = ThreatLowAccent,
        container = ThreatLowContainer,
        onContainer = ThreatLowOnContainer,
        border = ThreatLowAccent.copy(alpha = 0.35f)
    ),
    mediumRisk = ThreatBadgePalette(
        accent = ThreatMediumAccent,
        container = ThreatMediumContainer,
        onContainer = ThreatMediumOnContainer,
        border = ThreatMediumAccent.copy(alpha = 0.35f)
    ),
    highRisk = ThreatBadgePalette(
        accent = ThreatHighAccent,
        container = ThreatHighContainer,
        onContainer = ThreatHighOnContainer,
        border = ThreatHighAccent.copy(alpha = 0.40f)
    ),
    unknownRisk = ThreatBadgePalette(
        accent = ThreatUnknownAccent,
        container = ThreatUnknownContainer,
        onContainer = ThreatUnknownOnContainer,
        border = ThreatUnknownAccent.copy(alpha = 0.35f)
    )
)

private val LocalSentrixColors = staticCompositionLocalOf { DefaultSentrixExtendedColors }

private val SentrixDarkColorScheme = darkColorScheme(
    primary = SentrixElectricBlue,
    onPrimary = SentrixOnElectricBlue,
    primaryContainer = SentrixElectricBlueContainer,
    onPrimaryContainer = SentrixOnElectricBlueContainer,
    secondary = SentrixElectricCyan,
    onSecondary = SentrixOnElectricCyan,
    secondaryContainer = SentrixElectricCyanContainer,
    onSecondaryContainer = SentrixOnElectricCyanContainer,
    tertiary = SentrixIndigoAccent,
    onTertiary = SentrixOnIndigoAccent,
    tertiaryContainer = SentrixIndigoContainer,
    onTertiaryContainer = SentrixOnIndigoContainer,
    background = SentrixBackground,
    onBackground = SentrixOnBackground,
    surface = SentrixSurface,
    onSurface = SentrixOnSurface,
    surfaceVariant = SentrixSurfaceContainerHigh,
    onSurfaceVariant = SentrixOnSurfaceVariant,
    surfaceContainerLowest = SentrixBackground,
    surfaceContainerLow = SentrixSurfaceContainerLow,
    surfaceContainer = SentrixSurfaceContainer,
    surfaceContainerHigh = SentrixSurfaceContainerHigh,
    surfaceContainerHighest = SentrixSurfaceContainerHighest,
    outline = SentrixOutline,
    outlineVariant = SentrixOutlineVariant,
    error = SentrixError,
    onError = SentrixOnError,
    errorContainer = SentrixErrorContainer,
    onErrorContainer = SentrixOnErrorContainer
)

private val SentrixShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

object SentrixTheme {
    val colors: SentrixExtendedColors
        @Composable
        @ReadOnlyComposable
        get() = LocalSentrixColors.current
}

@Composable
fun SentrixTheme(
    content: @Composable () -> Unit
) {
    CompositionLocalProvider(LocalSentrixColors provides DefaultSentrixExtendedColors) {
        MaterialTheme(
            colorScheme = SentrixDarkColorScheme,
            typography = SentrixTypography,
            shapes = SentrixShapes,
            content = content
        )
    }
}
