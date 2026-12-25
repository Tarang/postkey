package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import io.postkey.android.ui.components.ChunkedAddressDisplay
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PostkeyColors.Background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Clear-Signing Review",
                color = PostkeyColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
            OutlinedButton(onClick = onClose) {
                Text("Back")
            }
        }

        // Plain Request Code (UX correlation only — strictly neutral, NO green security shield!)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.NeutralBadgeBg, RoundedCornerShape(10.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(10.dp))
                .padding(horizontal = 12.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "Request Code (UX correlation only)",
                    color = PostkeyColors.TextMuted,
                    fontSize = 11.sp
                )
                Text(
                    text = displayModel.requestCode,
                    color = PostkeyColors.TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
            }
            Text(
                text = "Seq #${displayModel.sequence}",
                color = PostkeyColors.TextMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp
            )
        }

        // Hard-Block Card (when blocked, Biometric Approve button is NEVER rendered)
        if (!displayModel.canApprove) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(12.dp))
                    .border(2.dp, PostkeyColors.DangerRed, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "HARD BLOCKED — SIGNING DISABLED",
                    color = PostkeyColors.DangerRed,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 14.sp
                )
                displayModel.hardBlockedReasons.forEach { reason ->
                    Text("• $reason", color = PostkeyColors.TextPrimary, fontSize = 12.sp)
                }
            }
        }

        // SECTION 1: Guaranteed On-Chain Constraints
        displayModel.guaranteed?.let { g ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "1. GUARANTEED ON-CHAIN CONSTRAINTS",
                    color = PostkeyColors.AccentBlue,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )
                Text(
                    text = "Decoded strictly locally from unsigned transaction bytes by PostkeyCore.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 11.sp
                )
                ConstraintRow("Action", g.actionTitle)
                ConstraintRow("Network", "${g.chainName} (Chain ${g.chainId})")
                ConstraintRow(
                    "Exact Spend",
                    "${g.outgoingAmountFormatted} ${g.outgoingSymbol} (${g.outgoingRepresentation.name})"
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
                        else -> "Unlabeled / New Recipient"
                    }
                )
                ConstraintRow("Max Total Gas Fee", "${g.maxTotalFeeNativeFormatted} ETH")
                if (g.estimatedL1DataFeeWei != "0") {
                    ConstraintRow("Est. L1 Data Fee (wei)", g.estimatedL1DataFeeWei)
                }
            }
        }

        // SECTION 2: Estimated Outcome & Independent Checks
        displayModel.estimated?.let { est ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "2. ESTIMATED OUTCOME & INDEPENDENT CHECKS",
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
                            text = "ANTI-POISONING WARNING",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 13.sp
                        )
                        Text(
                            text = est.poisoningReport.details
                                ?: "Recipient mimics a trusted address with different middle characters.",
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
                est.simulationBlockPinned?.let {
                    ConstraintRow("Pinned Block (EIP-1898)", it.take(18) + "…")
                }
                est.independentPriceCheckSummary?.let {
                    ConstraintRow("Independent Price Check", it)
                }
                ConstraintRow("Counterparty", est.counterpartyStatus)

                if (est.warnings.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        est.warnings.forEach { warn ->
                            Text(
                                text = warn.name,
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

        // SECTION 3: Untrusted Agent Context (strictly collapsed & visually muted at bottom!)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(10.dp))
                .border(1.dp, PostkeyColors.Border.copy(alpha = 0.6f), RoundedCornerShape(10.dp))
                .clickable { untrustedExpanded = !untrustedExpanded }
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "3. Untrusted Agent Context (not verified on-chain)",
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
                    text = displayModel.untrustedContext.sanitizedStatedReason.ifBlank { "(No reason provided)" },
                    color = PostkeyColors.TextMuted,
                    fontSize = 12.sp
                )
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            controller.toggleAgentMute(displayModel.untrustedContext.agentId, true)
                        }
                    }
                ) {
                    Text("Mute This Agent Offline")
                }
            }
        }

        // Refresh Quote (re-decodes locally & verifies original user bounds were not mutated)
        OutlinedButton(
            onClick = { scope.launch { controller.requoteSelectedApproval() } },
            enabled = !uiState.isBusy && uiState.pairedWorker != null,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Refresh Quote (Verify Bounds Locally)")
        }

        val secondaryVerified = uiState.selectedApproval?.let {
            it.dto.approvalId == displayModel.approvalId &&
                it.displayModel.sequence == displayModel.sequence &&
                it.secondaryChecksCompleted
        } == true

        if (!secondaryVerified && displayModel.canApprove) {
            Text(
                text = "Running independent secondary RPC & price sanity verification… Approve unlocks once verified.",
                color = PostkeyColors.WarningAmber,
                fontSize = 12.sp
            )
        }

        // Bottom Actions
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = { scope.launch { controller.rejectSelected() } },
                enabled = !uiState.isBusy,
                modifier = Modifier.weight(1f)
            ) {
                Text("Reject")
            }

            // Biometric Approve is ONLY enabled after local decode AND independent secondary checks complete with ZERO hard blocks!
            if (displayModel.canApprove && !uiState.isLocallyFrozen && !uiState.isKeyPermanentlyInvalidated) {
                Button(
                    onClick = {
                        val runner = biometricRunner ?: return@Button
                        scope.launch { controller.approveSelected(runner) }
                    },
                    enabled = secondaryVerified && biometricRunner != null && !uiState.isBusy,
                    colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.AccentBlue),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(if (secondaryVerified) "Approve (Biometrics)" else "Verifying…")
                }
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
        Spacer(Modifier.height(16.dp))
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
