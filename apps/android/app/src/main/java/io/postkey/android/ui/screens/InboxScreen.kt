package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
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

@Composable
fun InboxScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onOpenPairing: () -> Unit,
    onOpenConsents: () -> Unit,
    onOpenFreeze: () -> Unit
) {
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "Pending Inbox",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = when {
                        uiState.pairedWorker == null -> "Not paired — scan Worker QR to connect"
                        uiState.wsConnected -> "Live WebSocket (single-use ticket) + pull fallback"
                        else -> "Push-independent polling active (zero push required)"
                    },
                    color = if (uiState.wsConnected) PostkeyColors.HardwareGreen else PostkeyColors.TextSecondary,
                    fontSize = 11.sp
                )
            }
            OutlinedButton(
                onClick = { scope.launch { controller.refreshInboxOnce() } },
                enabled = uiState.pairedWorker != null
            ) {
                Text("Refresh")
            }
        }

        if (uiState.pairedWorker == null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("No Worker Paired Yet", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                Text(
                    "Pair your phone with your self-hosted Cloudflare Worker to receive pending agent approval requests.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Button(onClick = onOpenPairing, modifier = Modifier.fillMaxWidth()) {
                    Text("Pair Worker via QR")
                }
            }
        }

        if (uiState.pendingConsents.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(10.dp))
                    .border(1.dp, PostkeyColors.AccentBlue, RoundedCornerShape(10.dp))
                    .clickable(onClick = onOpenConsents)
                    .padding(12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${uiState.pendingConsents.size} Pending OAuth Agent Login(s)",
                        color = PostkeyColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                    Text(
                        text = "Review client name, redirect host, and exact scopes.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 11.sp
                    )
                }
                Text("Review →", color = PostkeyColors.AccentBlue, fontWeight = FontWeight.SemiBold)
            }
        }

        if (uiState.pendingApprovals.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("No pending spending requests", color = PostkeyColors.TextSecondary, fontSize = 14.sp)
                Spacer(Modifier.height(4.dp))
                Text(
                    "Max 1 pending approval per pocket per chain. Push is optional; inbox stays live automatically.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 11.sp
                )
            }
        } else {
            uiState.pendingApprovals.forEach { item ->
                val dm = item.displayModel
                val borderColor = if (dm.canApprove) PostkeyColors.AccentBlue else PostkeyColors.DangerRed
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                        .border(1.dp, borderColor, RoundedCornerShape(12.dp))
                        .clickable { controller.openApprovalForReview(item) }
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = dm.guaranteed?.actionTitle ?: "Blocked / Unrecognized Request",
                            color = if (dm.canApprove) PostkeyColors.TextPrimary else PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        // Plain Request Code (neutral, NO green security shield)
                        Text(
                            text = dm.requestCode,
                            color = PostkeyColors.TextSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier
                                .background(PostkeyColors.NeutralBadgeBg, RoundedCornerShape(6.dp))
                                .padding(horizontal = 8.dp, vertical = 2.dp)
                        )
                    }
                    if (dm.guaranteed != null) {
                        Text(
                            text = "${dm.guaranteed.outgoingAmountFormatted} ${dm.guaranteed.outgoingSymbol} on ${dm.guaranteed.chainName}",
                            color = PostkeyColors.TextPrimary,
                            fontSize = 14.sp
                        )
                    } else {
                        Text(
                            text = dm.hardBlockedReasons.firstOrNull() ?: "Blocked by local decoder",
                            color = PostkeyColors.DangerRed,
                            fontSize = 12.sp
                        )
                    }
                    Text(
                        text = "Tap to inspect Clear-Signing constraints →",
                        color = PostkeyColors.AccentBlue,
                        fontSize = 12.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))
        Button(
            onClick = onOpenFreeze,
            colors = ButtonDefaults.buttonColors(
                containerColor = if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.DangerRedContainer
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = if (uiState.isLocallyFrozen) "Panic Freeze Active — Manage" else "Emergency Offline Panic Freeze",
                color = if (uiState.isLocallyFrozen) PostkeyColors.TextPrimary else PostkeyColors.DangerRed
            )
        }
    }
}
