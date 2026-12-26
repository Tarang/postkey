package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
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
import io.postkey.android.bridge.ClearSigningDisplayModel
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.ChunkedAddressDisplay
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

/**
 * 3-Section Clear-Signing Approval Sheet (DESIGN.md §5.1):
 * 1. Guaranteed On-Chain Constraints (decoded strictly locally via `PostkeyCore`, NEVER from Worker summary).
 * 2. Estimated Outcome & Independent Checks (simulation diff, price check, warning chips,
 *    anti-poisoning alert, full chunked address with MIDDLE characters highlighted).
 * 3. Untrusted Agent Context (collapsed & visually muted at bottom).
 * 4. Plain Request Code (neutral styling, ZERO green security shield) + Biometric Approve / Reject.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ApprovalSheet(
    displayModel: ClearSigningDisplayModel,
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onClose: () -> Unit
) {
    val scope = rememberCoroutineScope()
    // Untrusted context strictly starts collapsed by default!
    var untrustedExpanded by remember(displayModel.approvalId) {
        mutableStateOf(!displayModel.untrustedContext.collapsedByDefault)
    }

    val secondaryVerified = uiState.selectedApproval?.let {
        it.dto.approvalId == displayModel.approvalId &&
            it.displayModel.sequence == displayModel.sequence &&
            it.secondaryChecksCompleted
    } == true

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Review Transaction",
                subtitle = "Verified directly on this phone",
                onBack = onClose,
                useCloseIcon = true
            )
        },
        bottomBar = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!secondaryVerified && displayModel.canApprove) {
                    Text(
                        text = "Running independent price & network verification… Approve unlocks once verified.",
                        color = PostkeyColors.WarningAmber,
                        fontSize = 12.sp
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = { scope.launch { controller.rejectSelected() } },
                        enabled = !uiState.isBusy,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(50.dp)
                    ) {
                        Text("Reject", fontWeight = FontWeight.SemiBold)
                    }

                    // Biometric Approve is ONLY enabled after local decode AND secondary verification pass with ZERO hard blocks!
                    if (displayModel.canApprove && !uiState.isLocallyFrozen && !uiState.isKeyPermanentlyInvalidated) {
                        Button(
                            onClick = {
                                val runner = biometricRunner ?: return@Button
                                scope.launch { controller.approveSelected(runner) }
                            },
                            enabled = secondaryVerified && biometricRunner != null && !uiState.isBusy,
                            colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.AccentBlue),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(50.dp)
                        ) {
                            Text(
                                text = if (secondaryVerified) "Approve" else "Verifying…",
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }
        }
    ) {
        // Plain Request Code (neutral correlation tag, ZERO green security shield!)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.NeutralBadgeBg, RoundedCornerShape(12.dp))
                .padding(horizontal = 14.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Request Code (matches chat)",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp
            )
            Text(
                text = displayModel.requestCode,
                color = PostkeyColors.TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
        }

        // Hard Blocks Banner (Signing strictly disabled when non-empty)
        if (displayModel.hardBlockedReasons.isNotEmpty()) {
            PostkeyCard(
                containerColor = PostkeyColors.DangerRedContainer,
                borderColor = PostkeyColors.DangerRed
            ) {
                Text(
                    text = "APPROVAL BLOCKED",
                    color = PostkeyColors.DangerRed,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 14.sp
                )
                displayModel.hardBlockedReasons.forEach { reason ->
                    Text("• $reason", color = PostkeyColors.TextPrimary, fontSize = 13.sp)
                }
            }
        }

        // SECTION 1: Guaranteed On-Chain Constraints
        displayModel.guaranteed?.let { g ->
            PostkeyCard(
                containerColor = PostkeyColors.SurfaceElevated,
                borderColor = PostkeyColors.AccentBlue.copy(alpha = 0.7f)
            ) {
                Text(
                    text = "1. GUARANTEED ON-CHAIN DETAILS",
                    color = PostkeyColors.AccentBlue,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )
                Text(
                    text = "Decoded locally from raw transaction data on this phone.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 11.sp
                )
                ConstraintRow("Action", g.actionTitle)
                ConstraintRow("Network", "${g.chainName} (${g.chainId})")
                ConstraintRow(
                    "Exact Spend",
                    "${g.outgoingAmountFormatted} ${g.outgoingSymbol}"
                )
                g.minimumOutFormatted?.let { minOut ->
                    ConstraintRow("Min Guaranteed Output", "$minOut ${g.incomingSymbol.orEmpty()}")
                }
                g.deadlineEpochSeconds?.let { dl ->
                    ConstraintRow("On-Chain Deadline", "Epoch $dl")
                }
                ConstraintRow(
                    "Recipient",
                    when {
                        g.isExternalVaultSelfTransfer -> "${g.recipientLabel ?: "External Vault"} (SELF-TRANSFER)"
                        g.recipientLabel != null -> g.recipientLabel
                        else -> "New / Unlabeled Recipient"
                    }
                )
                ConstraintRow("Max Network Fee", "${g.maxTotalFeeNativeFormatted} ETH")
                if (g.estimatedL1DataFeeWei != "0") {
                    ConstraintRow("Est. L1 Data Fee (wei)", g.estimatedL1DataFeeWei)
                }
            }
        }

        // SECTION 2: Estimated Outcome & Independent Checks
        displayModel.estimated?.let { est ->
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                Text(
                    text = "2. INDEPENDENT SAFETY CHECKS",
                    color = PostkeyColors.WarningAmber,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )

                // Anti-Poisoning Alert
                if (est.poisoningReport.isSuspicious) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(10.dp))
                            .border(1.dp, PostkeyColors.DangerRed, RoundedCornerShape(10.dp))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "LOOKALIKE ADDRESS WARNING",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 13.sp
                        )
                        Text(
                            text = est.poisoningReport.details
                                ?: "This recipient looks similar to one of your saved addresses, with different middle characters.",
                            color = PostkeyColors.TextPrimary,
                            fontSize = 12.sp
                        )
                    }
                }

                // Full chunked address highlighting the MIDDLE 24 hex characters!
                ChunkedAddressDisplay(
                    model = est.chunkedRecipient,
                    isSuspicious = est.poisoningReport.isSuspicious
                )

                est.simulationBalanceDiff?.let {
                    ConstraintRow("Simulation", it)
                }
                est.independentPriceCheckSummary?.let {
                    ConstraintRow("Price Check", it)
                }
                ConstraintRow("Recipient Status", est.counterpartyStatus)

                if (est.warnings.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        est.warnings.forEach { w ->
                            Text(
                                text = w.name.replace('_', ' '),
                                color = PostkeyColors.WarningAmber,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier
                                    .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(6.dp))
                                    .padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                }
            }
        }

        // SECTION 3: Untrusted Agent Context (STRICTLY COLLAPSED & VISUALLY MUTED BY DEFAULT)
        PostkeyCard(containerColor = PostkeyColors.Surface) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { untrustedExpanded = !untrustedExpanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "3. Untrusted Agent Note (unverified)",
                    color = PostkeyColors.TextMuted,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    text = if (untrustedExpanded) "Hide ▲" else "Show ▼",
                    color = PostkeyColors.TextMuted,
                    fontSize = 11.sp
                )
            }
            if (untrustedExpanded) {
                Text(
                    text = "Agent: ${displayModel.untrustedContext.agentName} (${displayModel.untrustedContext.agentId})",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Text(
                    text = displayModel.untrustedContext.sanitizedStatedReason.ifBlank { "(No note provided)" },
                    color = PostkeyColors.TextMuted,
                    fontSize = 12.sp
                )
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            controller.toggleAgentMute(displayModel.untrustedContext.agentId, true)
                        }
                    },
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text("Pause This Agent Offline")
                }
            }
        }

        // Refresh Quote (re-decodes locally & verifies original user bounds were not mutated)
        OutlinedButton(
            onClick = { scope.launch { controller.requoteSelectedApproval() } },
            enabled = !uiState.isBusy && uiState.pairedWorker != null,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Refresh Quote")
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}

@Composable
private fun ConstraintRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(text = label, color = PostkeyColors.TextSecondary, fontSize = 12.sp)
        Text(
            text = value,
            color = PostkeyColors.TextPrimary,
            fontWeight = FontWeight.SemiBold,
            fontSize = 12.sp
        )
    }
}
