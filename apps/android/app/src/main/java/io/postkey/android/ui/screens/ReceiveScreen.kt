package io.postkey.android.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.ChunkedAddressDisplay
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.components.QrCodeGenerator
import io.postkey.android.ui.components.SensitiveClipboard
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors

/**
 * Phone-Only Receive / Deposit Address Screen (DESIGN.md §2).
 *
 * Security invariants:
 * - Deposit QR codes are generated strictly locally on this phone — NEVER served by the Worker or MCP widget.
 * - Locked behind mandatory backup verification gate for Standard Wallet.
 */
@Composable
fun ReceiveScreen(
    uiState: PostkeyUiState,
    onGoToBackupVerify: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Receive Funds",
                subtitle = "Verified directly on this phone",
                onBack = onBack
            )
        }
    ) {
        if (!uiState.canShowReceiveAddress || uiState.pocketAddress.isNullOrBlank()) {
            PostkeyCard(
                containerColor = PostkeyColors.WarningAmberContainer,
                borderColor = PostkeyColors.WarningAmber
            ) {
                Text(
                    text = "Deposit Address Locked",
                    color = PostkeyColors.WarningAmber,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
                Text(
                    text = if (uiState.isKeyPermanentlyInvalidated) {
                        "Your wallet key needs recovery after biometric changes before funding."
                    } else {
                        "Finish your quick backup check before adding funds to your wallet."
                    },
                    color = PostkeyColors.TextPrimary,
                    fontSize = 13.sp
                )
                Button(
                    onClick = onGoToBackupVerify,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Finish Backup Check")
                }
            }
            return@AdaptivePageContainer
        }

        val addr = uiState.pocketAddress
        val qrBitmap = remember(addr) { QrCodeGenerator.generateQrBitmap(addr, 560) }
        val chunked = remember(addr) { AntiPoisoningFormatter.formatMiddleHighlightAddress(addr) }

        Box(
            modifier = Modifier.fillMaxWidth(),
            contentAlignment = Alignment.Center
        ) {
            Box(
                modifier = Modifier
                    .background(Color.White, RoundedCornerShape(20.dp))
                    .padding(18.dp)
            ) {
                Image(
                    bitmap = qrBitmap,
                    contentDescription = "Wallet Deposit QR Code",
                    modifier = Modifier.size(220.dp)
                )
            }
        }

        ChunkedAddressDisplay(model = chunked, isSuspicious = false)

        Button(
            onClick = {
                SensitiveClipboard.copyPublic(context, "Postkey Wallet Address", addr)
                copied = true
            },
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp)
        ) {
            Text(
                if (copied) "Address Copied" else "Copy Wallet Address",
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
        }

        PostkeyCard {
            Text(
                text = "Phone-Only Deposit Guarantee",
                color = PostkeyColors.HardwareGreen,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp
            )
            Text(
                text = "Only deposit to addresses shown directly on this phone. Postkey never displays deposit QR codes inside AI chat.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }
    }
}
