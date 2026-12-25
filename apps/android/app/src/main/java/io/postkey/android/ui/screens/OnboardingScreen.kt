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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.PocketMode
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

@Composable
fun OnboardingScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onFinishedOnboarding: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var selectedMode by remember { mutableStateOf(PocketMode.EOA) }
    var showRestoreMode by remember { mutableStateOf(uiState.isKeyPermanentlyInvalidated) }

    // Option B (Standard EOA) inputs
    var passphrase by remember { mutableStateOf("") }
    var confirmPassphrase by remember { mutableStateOf("") }
    var verifyPassphrase by remember { mutableStateOf("") }

    // Option A (Smart Pocket P-256 + Ledger Stax backup owner) inputs
    // Counterfactual Smart Account address is derived deterministically AFTER StrongBox P-256 keygen!
    var ledgerBackupOwner by remember { mutableStateOf("") }
    var factoryAddress by remember { mutableStateOf("") }
    var recoveryDelaySecText by remember { mutableStateOf("0") }
    var accountSaltHex by remember { mutableStateOf("0x0000000000000000000000000000000000000000000000000000000000000001") }

    // Offline restore inputs (also handles KeyPermanentlyInvalidatedException recovery)
    var restoreKitJson by remember { mutableStateOf(uiState.pendingRecoveryKitJson.orEmpty()) }
    var restorePassphrase by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = if (uiState.isKeyPermanentlyInvalidated) {
                "Recover Spending Key"
            } else {
                "Set Up Your Postkey Pocket"
            },
            color = PostkeyColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = "Postkey holds ONLY a separately funded Agent Pocket. Keep your main vault outside Postkey (e.g., Ledger Stax).",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp
        )

        // Mandatory pre-funding backup verification step for Standard Pocket (Option B)
        if (uiState.isProvisioned && uiState.pocketMode == PocketMode.EOA && !uiState.backupVerified && !showRestoreMode) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.WarningAmber, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Mandatory Backup Verification (Required Before Funding)",
                    color = PostkeyColors.WarningAmber,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Save your Argon2id Recovery Kit offline now, then re-enter your passphrase below to verify independent offline restore before your Receive address unlocks.",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
                Text(
                    text = "Pocket: ${uiState.pocketAddress.orEmpty()}",
                    color = PostkeyColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp
                )
                if (!uiState.pendingRecoveryKitJson.isNullOrBlank()) {
                    Text(
                        text = uiState.pendingRecoveryKitJson.take(260) + if (uiState.pendingRecoveryKitJson.length > 260) "…" else "",
                        color = PostkeyColors.TextSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(PostkeyColors.Background, RoundedCornerShape(8.dp))
                            .padding(8.dp)
                    )
                }
                OutlinedTextField(
                    value = verifyPassphrase,
                    onValueChange = { verifyPassphrase = it },
                    label = { Text("Re-enter Recovery Passphrase to Verify") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val kit = uiState.pendingRecoveryKitJson.orEmpty()
                        val passChars = verifyPassphrase.toCharArray()
                        verifyPassphrase = ""
                        val ok = controller.verifyStandardBackup(kit, passChars)
                        if (ok) onFinishedOnboarding()
                    },
                    enabled = verifyPassphrase.isNotEmpty() && !uiState.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Verify Offline Backup & Unlock Receive")
                }
            }
            return@Column
        }

        // Toggle Create vs Offline Restore
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = { showRestoreMode = false },
                modifier = Modifier.weight(1f)
            ) {
                Text("Create New Pocket")
            }
            OutlinedButton(
                onClick = { showRestoreMode = true },
                modifier = Modifier.weight(1f)
            ) {
                Text("Offline Restore")
            }
        }

        if (showRestoreMode) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Restore From Offline Argon2id Recovery Kit",
                    color = PostkeyColors.TextPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 15.sp
                )
                Text(
                    text = "Works 100% offline — use after device replacement or biometric key invalidation (KeyPermanentlyInvalidatedException).",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = restoreKitJson,
                    onValueChange = { restoreKitJson = it },
                    label = { Text("Recovery Kit JSON") },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = restorePassphrase,
                    onValueChange = { restorePassphrase = it },
                    label = { Text("Recovery Passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val runner = biometricRunner ?: return@Button
                        val kitSnapshot = restoreKitJson
                        val passChars = restorePassphrase.toCharArray()
                        restoreKitJson = ""
                        restorePassphrase = ""
                        scope.launch {
                            val ok = controller.recoverEoaFromKit(kitSnapshot, passChars, runner)
                            if (ok) onFinishedOnboarding()
                        }
                    },
                    enabled = restoreKitJson.isNotBlank() && restorePassphrase.isNotEmpty() && biometricRunner != null && !uiState.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Restore & Re-Bind Hardware Biometrics")
                }
            }
        } else {
            // Mode Selection Cards
            ModeCard(
                title = "Standard Pocket (Option B — EOA)",
                subtitle = "secp256k1 on Base & Arbitrum • StrongBox AES-256-GCM wrapping (explicit TEE fallback badge if unavailable) • Mandatory verified Argon2id Recovery Kit before funding.",
                selected = selectedMode == PocketMode.EOA,
                onClick = { selectedMode = PocketMode.EOA }
            )
            ModeCard(
                title = "Smart Pocket (Option A — StrongBox P-256 + Ledger Stax)",
                subtitle = "Non-extractable P-256 key generated directly inside StrongBox HSM (never enters RAM) • Configured Ledger Stax backup recovery owner • Atomic SwapGuard execution.",
                selected = selectedMode == PocketMode.SMART_ACCOUNT,
                onClick = { selectedMode = PocketMode.SMART_ACCOUNT }
            )

            if (selectedMode == PocketMode.EOA) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Argon2id Recovery Passphrase",
                        color = PostkeyColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                    Text(
                        text = "Used to encrypt your offline Recovery Kit (Argon2id m=64MiB, t=3, p=4, params bound in AAD). Minimum 12 characters.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 12.sp
                    )
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        label = { Text("Recovery Passphrase") },
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = confirmPassphrase,
                        onValueChange = { confirmPassphrase = it },
                        label = { Text("Confirm Passphrase") },
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            val runner = biometricRunner ?: return@Button
                            val passChars = passphrase.toCharArray()
                            passphrase = ""
                            confirmPassphrase = ""
                            scope.launch {
                                controller.provisionStandardEoa(passChars, runner)
                            }
                        },
                        enabled = passphrase.length >= 12 &&
                            passphrase == confirmPassphrase &&
                            biometricRunner != null &&
                            !uiState.isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Create Standard Pocket with Biometrics")
                    }
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Smart Pocket Hardware Configuration",
                        color = PostkeyColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                    Text(
                        text = "Your counterfactual Smart Account address is derived deterministically via CREATE2 AFTER generating your hardware P-256 key.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 12.sp
                    )
                    OutlinedTextField(
                        value = ledgerBackupOwner,
                        onValueChange = { ledgerBackupOwner = it },
                        label = { Text("Ledger Stax Backup Recovery Owner (0x...)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = factoryAddress,
                        onValueChange = { factoryAddress = it },
                        label = { Text("Deployed PostkeyAccountFactory Address (0x...)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = recoveryDelaySecText,
                        onValueChange = { recoveryDelaySecText = it.filter { ch -> ch.isDigit() } },
                        label = { Text("Recovery Timelock Delay (seconds, 0..2592000)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = accountSaltHex,
                        onValueChange = { accountSaltHex = it },
                        label = { Text("Account Salt (bytes32 0x + 64 hex)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            val delaySec = recoveryDelaySecText.toLongOrNull() ?: 0L
                            val ok = controller.provisionSmartAccount(
                                ledgerStaxBackupOwner = ledgerBackupOwner,
                                factoryAddress = factoryAddress,
                                recoveryDelaySec = delaySec,
                                accountSaltHex = accountSaltHex
                            )
                            if (ok) onFinishedOnboarding()
                        },
                        enabled = ledgerBackupOwner.isNotBlank() && factoryAddress.isNotBlank() && !uiState.isBusy,
                        colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.HardwareGreen),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Generate StrongBox P-256 & Derive CREATE2 Address", color = PostkeyColors.Background)
                    }
                }
            }
        }

        uiState.errorMessage?.let { err ->
            Text(text = err, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun ModeCard(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val border = if (selected) PostkeyColors.AccentBlue else PostkeyColors.Border
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
            .border(if (selected) 2.dp else 1.dp, border, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Text(
            text = title,
            color = PostkeyColors.TextPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp
        )
        Text(
            text = subtitle,
            color = PostkeyColors.TextSecondary,
            fontSize = 12.sp
        )
    }
}
