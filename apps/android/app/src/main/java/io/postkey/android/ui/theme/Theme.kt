package io.postkey.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp

object PostkeyColors {
    val Background = Color(0xFF0B0D12)
    val Surface = Color(0xFF151821)
    val SurfaceElevated = Color(0xFF1C202D)
    val Border = Color(0xFF242938)
    val TextPrimary = Color(0xFFF5F7FB)
    val TextSecondary = Color(0xFF9BA4B5)
    val TextMuted = Color(0xFF6B7487)
    val AccentBlue = Color(0xFF5B6CFF)
    val AccentBlueContainer = Color(0xFF1C2142)
    val HardwareGreen = Color(0xFF10B981)
    val HardwareGreenContainer = Color(0xFF0F2920)
    val WarningAmber = Color(0xFFF59E0B)
    val WarningAmberContainer = Color(0xFF2D210C)
    val DangerRed = Color(0xFFEF4444)
    val DangerRedContainer = Color(0xFF2F1418)
    val NeutralBadgeBg = Color(0xFF202534)
    val MiddleHighlightBg = Color(0xFF3A2A0A)
    val MiddleHighlightText = Color(0xFFFCD34D)
}

private val PostkeyDarkScheme = darkColorScheme(
    primary = PostkeyColors.AccentBlue,
    onPrimary = Color.White,
    primaryContainer = PostkeyColors.AccentBlueContainer,
    onPrimaryContainer = PostkeyColors.TextPrimary,
    secondary = PostkeyColors.HardwareGreen,
    onSecondary = Color(0xFF041A12),
    secondaryContainer = PostkeyColors.HardwareGreenContainer,
    onSecondaryContainer = PostkeyColors.TextPrimary,
    background = PostkeyColors.Background,
    onBackground = PostkeyColors.TextPrimary,
    surface = PostkeyColors.Surface,
    onSurface = PostkeyColors.TextPrimary,
    surfaceVariant = PostkeyColors.SurfaceElevated,
    onSurfaceVariant = PostkeyColors.TextSecondary,
    error = PostkeyColors.DangerRed,
    onError = Color.White,
    errorContainer = PostkeyColors.DangerRedContainer,
    onErrorContainer = PostkeyColors.TextPrimary,
    outline = PostkeyColors.Border
)

private val PostkeyShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp)
)

@Composable
fun PostkeyTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = PostkeyDarkScheme,
        shapes = PostkeyShapes,
        content = content
    )
}
