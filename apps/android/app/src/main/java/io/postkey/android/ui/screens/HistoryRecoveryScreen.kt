package io.postkey.android.ui.screens

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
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
import androidx.compose.ui.platform.LocalContext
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
fun HistoryRecoveryScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onOpenRecoveryOnboarding: () -> Unit,
    onOpenPairing: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var exportPassphrase by remember { mutableStateOf("") }
    var ephemeralExportedKit by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "History, Recovery & Device Security",
            color = PostkeyColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )

        // Device & Hardware Key Summary
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text("Hardware & Key Separation", color = PostkeyColors.AccentBlue, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            Text("Pocket Mode: ${uiState.pocketMode?.name ?: "None"}", color = PostkeyColors.TextPrimary, fontSize = 12.sp)
            Text(
                text = "Hardware Keystore: ${uiState.hardwareSecurityLevel.badgeLabel}",
                color = if (uiState.showTeeFallbackBadge) PostkeyColors.WarningAmber else PostkeyColors.HardwareGreen,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold
            )
            uiState.backupOwnerAddress?.let {
                Text("Ledger Stax Backup Owner: $it", color = PostkeyColors.TextSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
            }
            Text("Device ID: ${uiState.deviceId ?: "Not provisioned"}", color = PostkeyColors.TextSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
            Text("Device X-Wing KEM Version: v${uiState.kemKeyVersion} (device-bound, never backed up)", color = PostkeyColors.TextSecondary, fontSize = 11.sp)

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { scope.launch { controller.rotateDeviceKem() } },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Rotate X-Wing KEM")
                }
                OutlinedButton(
                    onClick = onOpenPairing,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Worker Pairing")
                }
            }
        }

        // Offline Recovery Kit Section (never retained on disk after initial verification; re-exported on demand with biometrics!)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("Offline Recovery Kit (Argon2id m=64MiB, t=3, p=4)", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            Text(
                text = "Recovery kits are purged from device storage once verified. Re-export on demand with biometrics or restore offline below.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp
            )
            if (uiState.pocketMode == PocketMode.EOA) {
                OutlinedTextField(
                    value = exportPassphrase,
                    onValueChange = { exportPassphrase = it },
                    label = { Text("Passphrase for Fresh Argon2id Export (min 12 chars)") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val runner = biometricRunner ?: return@OutlinedButton
                            val chars = exportPassphrase.toCharArray()
                            exportPassphrase = ""
                            scope.launch {
                                ephemeralExportedKit = controller.reExportRecoveryKit(chars, runner)
                            }
                        },
                        enabled = exportPassphrase.length >= 12 && biometricRunner != null && !uiState.isBusy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Biometric Export")
                    }
                    Button(
                        onClick = onOpenRecoveryOnboarding,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Restore Offline")
                    }
                }
                ephemeralExportedKit?.let { kit ->
                    OutlinedButton(
                        onClick = {
                            copySensitiveToClipboard(context, "Postkey Recovery Kit", kit)
                            ephemeralExportedKit = null
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Copy Kit (Marked Sensitive) & Clear")
                    }
                }
            } else {
                Button(
                    onClick = onOpenRecoveryOnboarding,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Restore / Recover Pocket")
                }
            }
        }

        // Direct Broadcast RPC / Bundler / Self-Hosted SwapGuard Config (#79 Finding 4)
        var editingChainId by remember { mutableStateOf(uiState.chainRpcConfigs.firstOrNull()?.chainId ?: 84532L) }
        val activeCfg = uiState.chainRpcConfigs.firstOrNull { it.chainId == editingChainId }
            ?: uiState.chainRpcConfigs.firstOrNull()
        var primaryRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.primaryRpcUrl.orEmpty()) }
        var secondaryRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.secondaryRpcUrl.orEmpty()) }
        var bundlerRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.bundlerUrl.orEmpty()) }
        var swapGuardInput by remember(activeCfg) { mutableStateOf(activeCfg?.swapGuardAddress.orEmpty()) }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                "Direct Broadcast RPC & Self-Hosted SwapGuard Config",
                color = PostkeyColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
            Text(
                "Pin your own HTTPS RPC/Bundler endpoints and self-hosted SwapGuard contract per chain (stored locally on phone; never trusted from Worker).",
                color = PostkeyColors.TextSecondary,
                fontSize = 11.sp
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                uiState.chainRpcConfigs.forEach { cfg ->
                    val selected = cfg.chainId == activeCfg?.chainId
                    OutlinedButton(
                        onClick = { editingChainId = cfg.chainId },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = if (selected) "• ${cfg.slug}" else cfg.slug,
                            fontSize = 10.sp
                        )
                    }
                }
            }
            if (activeCfg != null) {
                OutlinedTextField(
                    value = primaryRpcInput,
                    onValueChange = { primaryRpcInput = it },
                    label = { Text("${activeCfg.name} Primary RPC (HTTPS)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secondaryRpcInput,
                    onValueChange = { secondaryRpcInput = it },
                    label = { Text("Independent Secondary RPC (HTTPS)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = bundlerRpcInput,
                    onValueChange = { bundlerRpcInput = it },
                    label = { Text("ERC-4337 Bundler URL (HTTPS, optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = swapGuardInput,
                    onValueChange = { swapGuardInput = it },
                    label = { Text("Pinned Self-Hosted SwapGuard Address (0x…)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        controller.updateChainRpcConfig(
                            chainId = activeCfg.chainId,
                            primaryRpcUrl = primaryRpcInput,
                            secondaryRpcUrl = secondaryRpcInput,
                            bundlerUrl = bundlerRpcInput.ifBlank { null },
                            swapGuardAddress = swapGuardInput.ifBlank { null }
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Save ${activeCfg.name} Config")
                }
            }
        }

        // Hash-Chained Authorization History
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text("Hash-Chained Authorization Log", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(
                        text = "Local Chain: ${if (uiState.localChainIntegrityOk) "VERIFIED" else "TAMPERED!"} • Worker Signed Head: ${if (uiState.workerHeadVerified) "VERIFIED (seq ${uiState.lastVerifiedWorkerHead?.seq})" else "Unverified / Local"}",
                        color = if (uiState.localChainIntegrityOk) PostkeyColors.HardwareGreen else PostkeyColors.DangerRed,
                        fontSize = 11.sp
                    )
                }
                OutlinedButton(
                    onClick = {
                        copySensitiveToClipboard(context, "Postkey Receipts", controller.exportAuthReceiptsJson())
                    }
                ) {
                    Text("Export")
                }
            }

            if (uiState.authLogEntries.isEmpty()) {
                Text("No authorization events recorded yet.", color = PostkeyColors.TextMuted, fontSize = 12.sp)
            } else {
                uiState.authLogEntries.asReversed().take(25).forEach { entry ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(PostkeyColors.Background, RoundedCornerShape(8.dp))
                            .padding(8.dp)
                    ) {
                        Text(
                            text = "#${entry.seq} ${entry.action}",
                            color = PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp
                        )
                        if (entry.details.isNotBlank()) {
                            Text(entry.details, color = PostkeyColors.TextSecondary, fontSize = 11.sp)
                        }
                        Text(
                            text = "hash: ${entry.entryHash.take(20)}…",
                            color = PostkeyColors.TextMuted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp
                        )
                    }
                }
            }
        }
    }
}

private fun copySensitiveToClipboard(context: Context, label: String, secretText: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    val clip = ClipData.newPlainText(label, secretText).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
    }
    manager.setPrimaryClip(clip)
}
