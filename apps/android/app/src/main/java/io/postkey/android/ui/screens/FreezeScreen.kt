package io.postkey.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

/**
 * Three-Layer Panic Freeze & Per-Agent Offline Mute Screen (DESIGN.md §5.2).
 *
 * Works 100% offline using `LocalSafetyStore` + `device-auth` (NEVER touches spending keys).
 * Explicitly displays Residual Risk Warning for any already-broadcast pending transactions.
 */
@Composable
fun FreezeScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var freezeReason by remember { mutableStateOf("Suspicious activity") }
    var agentIdToMute by remember { mutableStateOf("") }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Freeze Wallet",
                subtitle = "Works instantly even offline",
                onBack = onBack
            )
        }
    ) {
        Text(
            text = "Freezing immediately blocks all approvals on this phone even without internet, and notifies your server to pause incoming requests — without unlocking your wallet key.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )

        PostkeyCard(
            containerColor = if (uiState.isLocallyFrozen) PostkeyColors.DangerRedContainer else PostkeyColors.SurfaceElevated,
            borderColor = if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.Border,
            borderWidthDp = if (uiState.isLocallyFrozen) 2 else 1
        ) {
            Text(
                text = if (uiState.isLocallyFrozen) "WALLET FROZEN" else "WALLET ACTIVE",
                color = if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.HardwareGreen,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 15.sp
            )
            if (!uiState.isLocallyFrozen) {
                OutlinedTextField(
                    value = freezeReason,
                    onValueChange = { freezeReason = it },
                    label = { Text("Reason (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = { scope.launch { controller.engagePanicFreeze(freezeReason) } },
                    colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.DangerRed),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                ) {
                    Text("Freeze Wallet Now", fontWeight = FontWeight.Bold)
                }
            } else {
                Text(
                    text = "Reason: ${uiState.freezeReason ?: "Manual Freeze"}",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 13.sp
                )
                OutlinedButton(
                    onClick = { scope.launch { controller.liftPanicFreeze() } },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Unfreeze Wallet")
                }
            }
        }

        // Layer 3: Explicit Residual Risk Warning for already-broadcast pending transactions
        PostkeyCard(
            containerColor = PostkeyColors.WarningAmberContainer,
            borderColor = PostkeyColors.WarningAmber
        ) {
            Text(
                text = "In-Flight Transactions Warning",
                color = PostkeyColors.WarningAmber,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp
            )
            if (uiState.residualPendingTxs.isEmpty()) {
                Text(
                    text = "No unconfirmed transactions are currently in flight.",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
            } else {
                Text(
                    text = "Transactions already broadcast to the network cannot be recalled by freezing without an on-chain replacement:",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
                uiState.residualPendingTxs.forEach { tx ->
                    Text(
                        text = "• [${tx.state}] Chain ${tx.chainId} Nonce ${tx.nonce}: ${tx.txHash}",
                        color = PostkeyColors.WarningAmber,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }
            }
        }

        // Per-Agent Local Mute
        PostkeyCard {
            Text(
                "Pause Individual AI Agent",
                color = PostkeyColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp
            )
            OutlinedTextField(
                value = agentIdToMute,
                onValueChange = { agentIdToMute = it },
                label = { Text("Agent ID to pause") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = {
                    val target = agentIdToMute.trim()
                    agentIdToMute = ""
                    scope.launch { controller.toggleAgentMute(target, muted = true) }
                },
                enabled = agentIdToMute.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Pause Agent Offline")
            }

            if (uiState.mutedAgentIds.isEmpty()) {
                Text("No paused agents.", color = PostkeyColors.TextMuted, fontSize = 12.sp)
            } else {
                uiState.mutedAgentIds.sorted().forEach { id ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(id, color = PostkeyColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        OutlinedButton(onClick = { scope.launch { controller.toggleAgentMute(id, muted = false) } }) {
                            Text("Unpause")
                        }
                    }
                }
            }
        }
    }
}
