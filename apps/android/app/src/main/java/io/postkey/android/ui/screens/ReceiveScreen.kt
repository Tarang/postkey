package io.postkey.android.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.ui.components.ChunkedAddressDisplay
import io.postkey.android.ui.components.QrCodeGenerator
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors

/**
 * Phone-Only Receive / Deposit Address Screen (DESIGN.md §2).
 *
 * Security invariants:
 * - Deposit QR codes are generated strictly locally on this phone — NEVER served by the Worker or MCP widget.
 * - Locked behind mandatory backup verification gate for Standard Pocket (Option B).
 */
@Composable
fun ReceiveScreen(
    uiState: PostkeyUiState,
    onGoToBackupVerify: () -> Unit
) {
    val context = LocalContext.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "Receive / Fund Agent Pocket",
            color = PostkeyColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.fillMaxWidth()
        )

        if (!uiState.canShowReceiveAddress || uiState.pocketAddress.isNullOrBlank()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.WarningAmber, RoundedCornerShape(12.dp))
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Deposit Address Locked",
                    color = PostkeyColors.WarningAmber,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
                Text(
                    text = if (uiState.isKeyPermanentlyInvalidated) {
                        "Your spending key was invalidated after biometric changes. Recover your pocket before funding."
                    } else {
                        "Complete mandatory offline Argon2id backup verification before funding your Standard Pocket."
                    },
                    color = PostkeyColors.TextPrimary,
                    fontSize = 13.sp
                )
                Button(onClick = onGoToBackupVerify, modifier = Modifier.fillMaxWidth()) {
                    Text("Complete Verification / Recovery")
                }
            }
            return@Column
        }

        val addr = uiState.pocketAddress
        val qrBitmap = remember(addr) { QrCodeGenerator.generateQrBitmap(addr, 560) }
        val chunked = remember(addr) { AntiPoisoningFormatter.formatMiddleHighlightAddress(addr) }

        Box(
            modifier = Modifier
                .background(Color.White, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Image(
                bitmap = qrBitmap,
                contentDescription = "Pocket Deposit QR Code",
                modifier = Modifier.size(220.dp)
            )
        }

        ChunkedAddressDisplay(model = chunked, isSuspicious = false)

        Button(
            onClick = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("Postkey Pocket Address", addr))
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Copy Pocket Address")
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(10.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(10.dp))
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = "Phone-Only Deposit Guarantee",
                color = PostkeyColors.HardwareGreen,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp
            )
            Text(
                text = "Only deposit to addresses displayed directly on this phone. Postkey NEVER renders deposit QR codes inside AI chat or Worker-hosted MCP widgets.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp
            )
        }
    }
}
