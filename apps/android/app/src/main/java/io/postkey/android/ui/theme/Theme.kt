package io.postkey.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object PostkeyColors {
    val Background = Color(0xFF0B0F17)
    val Surface = Color(0xFF131A26)
    val SurfaceElevated = Color(0xFF1B2433)
    val Border = Color(0xFF283448)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
    val TextMuted = Color(0xFF64748B)
    val AccentBlue = Color(0xFF3B82F6)
    val HardwareGreen = Color(0xFF10B981)
    val WarningAmber = Color(0xFFF59E0B)
    val WarningAmberContainer = Color(0xFF33240B)
    val DangerRed = Color(0xFFEF4444)
    val DangerRedContainer = Color(0xFF381316)
    val NeutralBadgeBg = Color(0xFF1E293B)
    val MiddleHighlightBg = Color(0xFF3B2B08)
    val MiddleHighlightText = Color(0xFFFCD34D)
}

private val PostkeyDarkScheme = darkColorScheme(
    primary = PostkeyColors.AccentBlue,
    onPrimary = Color.White,
    secondary = PostkeyColors.HardwareGreen,
    onSecondary = Color.Black,
    background = PostkeyColors.Background,
    onBackground = PostkeyColors.TextPrimary,
    surface = PostkeyColors.Surface,
    onSurface = PostkeyColors.TextPrimary,
    surfaceVariant = PostkeyColors.SurfaceElevated,
    onSurfaceVariant = PostkeyColors.TextSecondary,
    error = PostkeyColors.DangerRed,
    onError = Color.White,
    outline = PostkeyColors.Border
)

@Composable
fun PostkeyTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = PostkeyDarkScheme,
        content = content
    )
}
