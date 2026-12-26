package io.postkey.android.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.PocketMode
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.components.SensitiveClipboard
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Tab 3: Activity (clean chronological authorization log with export).
 */
@Composable
fun ActivityScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController
) {
    val context = LocalContext.current
    var exportedNotice by remember { mutableStateOf(false) }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Activity",
                subtitle = if (uiState.localChainIntegrityOk) "Tamper-evident local log verified" else "Log integrity warning!",
                actions = {
                    OutlinedButton(
                        onClick = {
                            SensitiveClipboard.copySensitive(
                                context,
                                "Postkey Activity Receipts",
                                controller.exportAuthReceiptsJson()
                            )
                            exportedNotice = true
                        },
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.padding(end = 8.dp)
                    ) {
                        Text(if (exportedNotice) "Copied" else "Export", fontSize = 12.sp)
                    }
                }
            )
        }
    ) {
        if (!uiState.localChainIntegrityOk) {
            PostkeyCard(
                containerColor = PostkeyColors.DangerRedContainer,
                borderColor = PostkeyColors.DangerRed
            ) {
                Text(
                    "Local Activity Log Tamper Detected",
                    color = PostkeyColors.DangerRed,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp
                )
            }
        }

        if (uiState.authLogEntries.isEmpty()) {
            PostkeyCard {
                Text(
                    "No activity recorded yet.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    "Every approval, rejection, server pairing, and freeze action is recorded locally on this phone.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 12.sp
                )
            }
        } else {
            uiState.authLogEntries.asReversed().take(40).forEach { entry ->
                PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = friendlyActionTitle(entry.action),
                            color = PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = "#${entry.seq}",
                            color = PostkeyColors.TextMuted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    }
                    if (entry.details.isNotBlank()) {
                        Text(
                            text = entry.details,
                            color = PostkeyColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }
    }
}

/**
 * Tab 4: Clean Consumer Settings Home routing cleanly to focused subpages (all with Back arrows!).
 */
@Composable
fun SettingsHomeScreen(
    uiState: PostkeyUiState,
    onOpenPairing: () -> Unit,
    onOpenContacts: () -> Unit,
    onOpenFreeze: () -> Unit,
    onOpenBackupRecovery: () -> Unit,
    onOpenNetworks: () -> Unit,
    onOpenSecurityDetails: () -> Unit
) {
    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(title = "Settings")
        }
    ) {
        PostkeyCard {
            Text("WALLET & SERVER", color = PostkeyColors.TextMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            SettingsRowItem(
                icon = Icons.Default.Cloud,
                title = "Connected Server",
                subtitle = uiState.pairedWorker?.workerUrl ?: "Not connected yet — tap to scan QR",
                onClick = onOpenPairing
            )
            SettingsRowItem(
                icon = Icons.Default.Contacts,
                title = "Address Book & Cold Vault",
                subtitle = "${uiState.contacts.size} trusted address(es)",
                onClick = onOpenContacts
            )
            SettingsRowItem(
                icon = Icons.Default.Lock,
                title = "Freeze Wallet & Muted Agents",
                subtitle = if (uiState.isLocallyFrozen) "Currently FROZEN" else "${uiState.mutedAgentIds.size} paused agent(s)",
                onClick = onOpenFreeze
            )
        }

        PostkeyCard {
            Text("BACKUP & ADVANCED", color = PostkeyColors.TextMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            SettingsRowItem(
                icon = Icons.Default.Restore,
                title = "Backup & Recovery",
                subtitle = "Save a backup file or restore an existing wallet",
                onClick = onOpenBackupRecovery
            )
            SettingsRowItem(
                icon = Icons.Default.Hub,
                title = "Networks & SwapGuard",
                subtitle = "Custom RPC endpoints & self-hosted SwapGuard addresses",
                onClick = onOpenNetworks
            )
            SettingsRowItem(
                icon = Icons.Default.Shield,
                title = "Security Details",
                subtitle = "${uiState.hardwareSecurityLevel.badgeLabel} • Crypto & device specs",
                onClick = onOpenSecurityDetails
            )
        }
    }
}

/**
 * Settings Subpage: Backup & Recovery (native `.postkey` file export + offline restore).
 */
@Composable
fun BackupRecoveryScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onOpenRestoreWallet: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var exportPassword by remember { mutableStateOf("") }
    var ephemeralExportedKit by remember { mutableStateOf<String?>(null) }
    var savedStatus by remember { mutableStateOf<String?>(null) }
    var showAdvancedCopy by remember { mutableStateOf(false) }

    val saveExportedFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val kit = ephemeralExportedKit ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(kit.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: error("Could not write backup file")
                }
            }.onSuccess {
                ephemeralExportedKit = null
                savedStatus = "Saved Postkey-Backup.postkey and cleared from memory."
            }.onFailure { err ->
                savedStatus = err.message ?: "Failed to save backup file"
            }
        }
    }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Backup & Recovery",
                onBack = onBack
            )
        }
    ) {
        if (uiState.pocketMode == PocketMode.EOA) {
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                Text(
                    "Export Fresh Backup File",
                    color = PostkeyColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
                Text(
                    "Create a fresh encrypted backup file locked with a new backup password. Requires biometric approval.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp
                )
                OutlinedTextField(
                    value = exportPassword,
                    onValueChange = { exportPassword = it },
                    label = { Text("Backup Password (12+ characters)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val runner = biometricRunner ?: return@Button
                        val chars = exportPassword.toCharArray()
                        exportPassword = ""
                        scope.launch {
                            ephemeralExportedKit = controller.reExportRecoveryKit(chars, runner)
                        }
                    },
                    enabled = exportPassword.length >= 12 && biometricRunner != null && !uiState.isBusy,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Prepare Backup with Biometrics", fontWeight = FontWeight.SemiBold)
                }

                if (ephemeralExportedKit != null) {
                    Button(
                        onClick = { saveExportedFileLauncher.launch("Postkey-Backup.postkey") },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Save Backup File (.postkey)")
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showAdvancedCopy = !showAdvancedCopy },
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("Advanced copy option", color = PostkeyColors.TextMuted, fontSize = 12.sp)
                        Text(if (showAdvancedCopy) "Hide ▲" else "Show ▼", color = PostkeyColors.TextMuted, fontSize = 12.sp)
                    }
                    if (showAdvancedCopy) {
                        OutlinedButton(
                            onClick = {
                                ephemeralExportedKit?.let { kit ->
                                    SensitiveClipboard.copySensitive(context, "Postkey Backup", kit)
                                    ephemeralExportedKit = null
                                    savedStatus = "Copied encrypted backup (marked sensitive) & cleared."
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Copy Backup Text (Sensitive)")
                        }
                    }
                }

                savedStatus?.let {
                    Text(it, color = PostkeyColors.HardwareGreen, fontSize = 12.sp)
                }
            }
        } else if (uiState.pocketMode == PocketMode.SMART_ACCOUNT) {
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                Text(
                    "Smart Wallet Backup Owner",
                    color = PostkeyColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
                Text(
                    "Your Smart Wallet is protected by your phone's hardware security chip with your Ledger configured as backup recovery owner.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 13.sp
                )
                uiState.backupOwnerAddress?.let { owner ->
                    Text(
                        text = owner,
                        color = PostkeyColors.HardwareGreen,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp
                    )
                }
            }
        }

        PostkeyCard {
            Text(
                "Restore an Existing Wallet",
                color = PostkeyColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp
            )
            Text(
                "Recover from a saved .postkey backup file completely offline.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp
            )
            OutlinedButton(
                onClick = onOpenRestoreWallet,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Open Offline Restore")
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}

/**
 * Settings Subpage: Persistent Per-Chain HTTPS RPC / Bundler / Self-Hosted SwapGuard Config (#79.4).
 */
@Composable
fun NetworksConfigScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    var editingChainId by remember { mutableStateOf(uiState.chainRpcConfigs.firstOrNull()?.chainId ?: 84532L) }
    val activeCfg = uiState.chainRpcConfigs.firstOrNull { it.chainId == editingChainId }
        ?: uiState.chainRpcConfigs.firstOrNull()
    var primaryRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.primaryRpcUrl.orEmpty()) }
    var secondaryRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.secondaryRpcUrl.orEmpty()) }
    var bundlerRpcInput by remember(activeCfg) { mutableStateOf(activeCfg?.bundlerUrl.orEmpty()) }
    var swapGuardInput by remember(activeCfg) { mutableStateOf(activeCfg?.swapGuardAddress.orEmpty()) }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Networks & SwapGuard",
                subtitle = "Stored locally on this phone",
                onBack = onBack
            )
        }
    ) {
        Text(
            "Configure your own HTTPS RPC/Bundler endpoints and self-hosted SwapGuard contract per chain. SwapGuard addresses are pinned strictly on this phone and never trusted from the server.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )

        PostkeyCard {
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
                    label = { Text("Bundler URL (HTTPS, optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = swapGuardInput,
                    onValueChange = { swapGuardInput = it },
                    label = { Text("Pinned Self-Hosted SwapGuard (0x…)") },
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
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Save ${activeCfg.name} Config")
                }
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}

/**
 * Settings Subpage: Security Details (all cryptographic & protocol specs tucked cleanly here!).
 */
@Composable
fun SecurityDetailsScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Security Details",
                subtitle = "Hardware & cryptographic specs",
                onBack = onBack
            )
        }
    ) {
        PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
            Text("Hardware Key Isolation", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            DetailRow("Security Level", uiState.hardwareSecurityLevel.badgeLabel)
            DetailRow(
                "Wallet Mode",
                when (uiState.pocketMode) {
                    PocketMode.EOA -> "Standard Wallet (Option B — EIP-1559 EOA)"
                    PocketMode.SMART_ACCOUNT -> "Smart Wallet (Option A — ERC-4337 P-256)"
                    null -> "Not provisioned"
                }
            )
            DetailRow("Backup Verified", if (uiState.backupVerified) "Yes" else "Pending")
            DetailRow("Local Log Integrity", if (uiState.localChainIntegrityOk) "Verified (SHA-256 chain)" else "TAMPERED")
            DetailRow(
                "Server Signed Head",
                if (uiState.workerHeadVerified) "Verified (seq ${uiState.lastVerifiedWorkerHead?.seq})" else "Local only"
            )
        }

        PostkeyCard {
            Text("Post-Quantum Transport & Backup Specs", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            DetailRow("Envelope Encryption", "X-Wing (ML-KEM-768 + X25519) + HPKE AES-256-GCM")
            DetailRow("Authentication", "LAMPS Composite Ed25519 + ML-DSA-65")
            DetailRow("Backup KDF", "Argon2id (m=64MiB, t=3, p=4, AAD-bound)")
            DetailRow("Device ID", uiState.deviceId ?: "Not provisioned")
            DetailRow("Transport Key Version", "v${uiState.kemKeyVersion}")
            OutlinedButton(
                onClick = { scope.launch { controller.rotateDeviceKem() } },
                enabled = !uiState.isBusy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Rotate Device Encryption Key (X-Wing)")
            }
        }
    }
}

@Composable
private fun SettingsRowItem(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(PostkeyColors.Background, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = PostkeyColors.AccentBlue,
            modifier = Modifier.size(20.dp)
        )
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = PostkeyColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            Text(subtitle, color = PostkeyColors.TextSecondary, fontSize = 12.sp)
        }
        Icon(
            imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = PostkeyColors.TextMuted,
            modifier = Modifier.size(20.dp)
        )
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, color = PostkeyColors.TextMuted, fontSize = 11.sp)
        Text(value, color = PostkeyColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
    }
}

private fun friendlyActionTitle(action: String): String = when (action) {
    "POCKET_PROVISIONED_EOA" -> "Standard Wallet Created"
    "POCKET_PROVISIONED_SMART", "POCKET_PROVISIONED_SMART_P256" -> "Smart Wallet Created"
    "UNVERIFIED_SETUP_RESET" -> "Setup Restarted"
    "BACKUP_VERIFIED" -> "Backup Verified"
    "EOA_RECOVERED_OFFLINE" -> "Wallet Restored Offline"
    "DEVICE_PAIRED" -> "Server Connected"
    "BROADCAST_SUBMITTED" -> "Transaction Sent"
    "SUBMISSION_UNKNOWN" -> "Transaction Pending Reconciliation"
    "BROADCAST_REJECTED", "USEROP_REJECTED" -> "Transaction Rejected by Network"
    "APPROVAL_REJECTED" -> "Request Rejected"
    "PANIC_FREEZE_LOCAL" -> "Wallet Frozen"
    "PANIC_FREEZE_LIFTED" -> "Wallet Unfrozen"
    "AGENT_MUTED" -> "AI Agent Paused"
    "AGENT_UNMUTED" -> "AI Agent Unpaused"
    "AGENT_TOKEN_MINTED" -> "AI Agent Connected"
    "AGENT_TOKEN_REVOKED" -> "AI Agent Revoked"
    "OAUTH_CONSENT_APPROVED" -> "AI Sign-In Allowed"
    "OAUTH_CONSENT_DENIED" -> "AI Sign-In Denied"
    "DEVICE_KEM_ROTATED" -> "Device Encryption Key Rotated"
    else -> action.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }
}
