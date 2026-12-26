package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.RadioButtonUnchecked
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.components.SensitiveClipboard
import io.postkey.android.ui.components.formatCompactOwnAddress
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

@Composable
fun InboxScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onOpenPairing: () -> Unit,
    onOpenConnectAi: () -> Unit,
    onOpenReceive: () -> Unit,
    onOpenContacts: () -> Unit,
    onOpenConsents: () -> Unit,
    onOpenFreeze: () -> Unit,
    onOpenBackupVerify: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var copiedAddr by remember { mutableStateOf(false) }

    LaunchedEffect(uiState.pairedWorker?.workerId) {
        if (uiState.pairedWorker != null) {
            controller.refreshAgentTokens()
        }
    }

    val statusText = when {
        uiState.isLocallyFrozen -> "Wallet Frozen"
        uiState.pairedWorker == null -> "Server not connected"
        uiState.wsConnected -> "Connected • Live"
        else -> "Connected"
    }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Postkey",
                subtitle = statusText,
                actions = {
                    if (uiState.pairedWorker != null) {
                        IconButton(onClick = { scope.launch { controller.refreshInboxOnce() } }) {
                            Icon(
                                imageVector = Icons.Default.Refresh,
                                contentDescription = "Refresh",
                                tint = PostkeyColors.TextSecondary
                            )
                        }
                    }
                }
            )
        }
    ) {
        // 1. Pending Approvals right at the top when any request is waiting!
        if (uiState.pendingApprovals.isNotEmpty()) {
            Text(
                text = "PENDING APPROVALS (${uiState.pendingApprovals.size})",
                color = PostkeyColors.AccentBlue,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            uiState.pendingApprovals.forEach { item ->
                val dm = item.displayModel
                val borderColor = if (dm.canApprove) PostkeyColors.AccentBlue else PostkeyColors.DangerRed
                PostkeyCard(
                    containerColor = PostkeyColors.SurfaceElevated,
                    borderColor = borderColor,
                    modifier = Modifier.clickable { controller.openApprovalForReview(item) }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = dm.guaranteed?.actionTitle ?: "Blocked Request",
                            color = if (dm.canApprove) PostkeyColors.TextPrimary else PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        // Plain neutral Request Code pill (NO green security shield)
                        Text(
                            text = dm.requestCode,
                            color = PostkeyColors.TextSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier
                                .background(PostkeyColors.NeutralBadgeBg, RoundedCornerShape(6.dp))
                                .padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                    if (dm.guaranteed != null) {
                        Text(
                            text = "${dm.guaranteed.outgoingAmountFormatted} ${dm.guaranteed.outgoingSymbol} on ${dm.guaranteed.chainName}",
                            color = PostkeyColors.TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium
                        )
                    } else {
                        Text(
                            text = dm.hardBlockedReasons.firstOrNull() ?: "Blocked by safety check",
                            color = PostkeyColors.DangerRed,
                            fontSize = 12.sp
                        )
                    }
                    Text(
                        text = "Tap to review details →",
                        color = PostkeyColors.AccentBlue,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }

        // 2. Pending AI Sign-In Banner
        if (uiState.pendingConsents.isNotEmpty()) {
            PostkeyCard(
                containerColor = PostkeyColors.AccentBlueContainer,
                borderColor = PostkeyColors.AccentBlue,
                modifier = Modifier.clickable(onClick = onOpenConsents)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "${uiState.pendingConsents.size} AI Sign-In Request(s)",
                            color = PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = "Review app name and permissions before allowing.",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                    Text("Review →", color = PostkeyColors.AccentBlue, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 3. Setup Checklist Card (shown until server is connected & agent added)
        val hasServer = uiState.pairedWorker != null
        val hasAgents = uiState.agentTokens.any { !it.revoked && it.tokenType != "oauth_refresh" }
        if (!hasServer || !hasAgents) {
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                Text(
                    text = "Get Started",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
                ChecklistRow(
                    title = "1. Wallet Ready",
                    done = uiState.canShowReceiveAddress,
                    actionLabel = if (uiState.canShowReceiveAddress) null else "Verify",
                    onClick = if (uiState.canShowReceiveAddress) null else onOpenBackupVerify
                )
                ChecklistRow(
                    title = "2. Connect Your Server",
                    done = hasServer,
                    actionLabel = if (hasServer) null else "Scan QR",
                    onClick = if (hasServer) null else onOpenPairing
                )
                ChecklistRow(
                    title = "3. Connect Grok / Claude / CLI",
                    done = hasAgents,
                    actionLabel = if (hasAgents) null else "Set Up",
                    onClick = onOpenConnectAi
                )
            }
        }

        // 4. Wallet Address + Receive Quick Card (strictly phone-only!)
        PostkeyCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Your Spending Wallet",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .background(
                            if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.HardwareGreen,
                            CircleShape
                        )
                )
            }

            if (uiState.canShowReceiveAddress && !uiState.pocketAddress.isNullOrBlank()) {
                Text(
                    text = formatCompactOwnAddress(uiState.pocketAddress),
                    color = PostkeyColors.TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onOpenReceive,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Receive QR")
                    }
                    OutlinedButton(
                        onClick = {
                            SensitiveClipboard.copyPublic(context, "Postkey Wallet Address", uiState.pocketAddress)
                            copiedAddr = true
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (copiedAddr) "Copied" else "Copy")
                    }
                }
            } else {
                Text(
                    text = "Complete backup verification to unlock your Receive address.",
                    color = PostkeyColors.WarningAmber,
                    fontSize = 13.sp
                )
                Button(
                    onClick = onOpenBackupVerify,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Verify Backup")
                }
            }
        }

        // 5. Empty Pending State (calm, clean)
        if (uiState.pendingApprovals.isEmpty() && hasServer) {
            PostkeyCard {
                Text(
                    text = "All caught up",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "No pending approvals right now. New requests from your AI agents will appear here automatically.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 18.sp
                )
            }
        }

        // 6. Quick Controls (Contacts + Subtle Freeze Wallet Toggle)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = onOpenContacts,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Icon(Icons.Default.Contacts, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Address Book")
            }
            OutlinedButton(
                onClick = onOpenFreeze,
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = if (uiState.isLocallyFrozen) PostkeyColors.DangerRedContainer else PostkeyColors.Surface,
                    contentColor = if (uiState.isLocallyFrozen) PostkeyColors.DangerRed else PostkeyColors.TextSecondary
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (uiState.isLocallyFrozen) "Frozen" else "Freeze Wallet")
            }
        }
    }
}

@Composable
private fun ChecklistRow(
    title: String,
    done: Boolean,
    actionLabel: String?,
    onClick: (() -> Unit)?
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.weight(1f)
        ) {
            Icon(
                imageVector = if (done) Icons.Default.CheckCircle else Icons.Default.RadioButtonUnchecked,
                contentDescription = null,
                tint = if (done) PostkeyColors.HardwareGreen else PostkeyColors.TextMuted,
                modifier = Modifier.size(20.dp)
            )
            Text(
                text = title,
                color = if (done) PostkeyColors.TextSecondary else PostkeyColors.TextPrimary,
                fontSize = 14.sp,
                fontWeight = if (done) FontWeight.Normal else FontWeight.Medium
            )
        }
        if (actionLabel != null) {
            Text(
                text = "$actionLabel →",
                color = PostkeyColors.AccentBlue,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}
