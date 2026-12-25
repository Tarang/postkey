package io.postkey.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.ChunkedAddressDisplayModel
import io.postkey.android.ui.theme.PostkeyColors

/**
 * Anti-Address-Poisoning Full Chunked Address Display (DESIGN.md §5.2).
 *
 * Displays the ENTIRE 42-character EVM address in 4-character hex chunks with the
 * **MIDDLE 24 hex characters** prominently highlighted — NEVER truncating the middle or
 * asking the user to confirm only the last 6 characters (which poisoners easily grind).
 */
@Composable
fun ChunkedAddressDisplay(
    model: ChunkedAddressDisplayModel,
    isSuspicious: Boolean,
    modifier: Modifier = Modifier
) {
    val borderColor = if (isSuspicious) PostkeyColors.DangerRed else PostkeyColors.WarningAmber.copy(alpha = 0.6f)
    val annotated = buildAnnotatedString {
        withStyle(SpanStyle(color = PostkeyColors.TextSecondary, fontFamily = FontFamily.Monospace)) {
            append(model.prefixSegment)
            append("  ")
        }
        withStyle(
            SpanStyle(
                color = if (isSuspicious) PostkeyColors.DangerRed else PostkeyColors.MiddleHighlightText,
                background = if (isSuspicious) PostkeyColors.DangerRedContainer else PostkeyColors.MiddleHighlightBg,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.ExtraBold
            )
        ) {
            append(model.middleHighlightedChunks.joinToString(" "))
        }
        withStyle(SpanStyle(color = PostkeyColors.TextSecondary, fontFamily = FontFamily.Monospace)) {
            append("  ")
            append(model.suffixSegment)
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(PostkeyColors.Surface, RoundedCornerShape(10.dp))
            .border(1.dp, borderColor, RoundedCornerShape(10.dp))
            .padding(12.dp)
    ) {
        Text(
            text = if (isSuspicious) {
                "ANTI-POISONING ALERT — Check highlighted MIDDLE characters carefully!"
            } else {
                "Full Address — Verify highlighted MIDDLE characters"
            },
            color = if (isSuspicious) PostkeyColors.DangerRed else PostkeyColors.WarningAmber,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = annotated,
            fontSize = 14.sp,
            lineHeight = 22.sp
        )
    }
}
