package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
    controller: PostkeyAppController
) {
    val scope = rememberCoroutineScope()
    var freezeReason by remember { mutableStateOf("Suspicious agent activity") }
    var agentIdToMute by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Offline Panic Freeze & Agent Mute",
            color = PostkeyColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = "Layer 1 locks all signing on this phone 100% offline immediately. Layer 2 synchronously freezes the Worker Coordinator via device-auth without unlocking spending keys.",
            color = PostkeyColors.TextSecondary,
            fontSize = 12.sp
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    if (uiState.isLocallyFrozen) PostkeyColors.DangerRedContainer else PostkeyColors.SurfaceElevated,
                    RoundedCornerShape(12.dp)
                )
                .border(
                    2.dp,
                    if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.Border,
                    RoundedCornerShape(12.dp)
                )
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = if (uiState.isLocallyFrozen) "STATUS: POCKET FROZEN" else "STATUS: ACTIVE",
                color = if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.HardwareGreen,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 15.sp
            )
            if (!uiState.isLocallyFrozen) {
                OutlinedTextField(
                    value = freezeReason,
                    onValueChange = { freezeReason = it },
                    label = { Text("Freeze Reason (logged locally)") },
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = { scope.launch { controller.engagePanicFreeze(freezeReason) } },
                    colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.DangerRed),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("ENGAGE OFFLINE PANIC FREEZE")
                }
            } else {
                Text(
                    text = "Reason: ${uiState.freezeReason ?: "Manual Panic Freeze"}",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
                OutlinedButton(
                    onClick = { scope.launch { controller.liftPanicFreeze() } },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Lift Panic Freeze")
                }
            }
        }

        // Layer 3: Explicit Residual Risk Warning for already-broadcast pending transactions
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.WarningAmber, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = "Layer 3 — Residual Risk Warning (In-Flight Broadcasts)",
                color = PostkeyColors.WarningAmber,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp
            )
            if (uiState.residualPendingTxs.isEmpty()) {
                Text(
                    text = "No unconfirmed locally-broadcast transactions in flight.",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
            } else {
                Text(
                    text = "Transactions already broadcast to mempool CANNOT be recalled by Panic Freeze without on-chain nonce replacement:",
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
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("Per-Agent Offline Mute", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            OutlinedTextField(
                value = agentIdToMute,
                onValueChange = { agentIdToMute = it },
                label = { Text("Agent Client ID to Mute") },
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = {
                    val target = agentIdToMute.trim()
                    agentIdToMute = ""
                    scope.launch { controller.toggleAgentMute(target, muted = true) }
                },
                enabled = agentIdToMute.isNotBlank(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Mute Agent Offline")
            }

            if (uiState.mutedAgentIds.isEmpty()) {
                Text("No muted agents.", color = PostkeyColors.TextMuted, fontSize = 12.sp)
            } else {
                uiState.mutedAgentIds.sorted().forEach { id ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(id, color = PostkeyColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        OutlinedButton(onClick = { scope.launch { controller.toggleAgentMute(id, muted = false) } }) {
                            Text("Unmute")
                        }
                    }
                }
            }
        }
    }
}
