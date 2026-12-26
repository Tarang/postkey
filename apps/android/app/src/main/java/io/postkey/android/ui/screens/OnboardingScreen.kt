package io.postkey.android.ui.screens

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import io.postkey.android.ui.components.formatCompactOwnAddress
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class OnboardingStep {
    WELCOME,
    CREATE_WALLET,
    SAVE_BACKUP,
    VERIFY_BACKUP,
    RESTORE_WALLET
}

@Composable
fun OnboardingScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onFinishedOnboarding: () -> Unit,
    onCancel: (() -> Unit)? = null,
    startInRestoreMode: Boolean = false
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedMode by remember { mutableStateOf(PocketMode.EOA) }
    var step by remember {
        mutableStateOf(
            when {
                startInRestoreMode || uiState.isKeyPermanentlyInvalidated -> OnboardingStep.RESTORE_WALLET
                uiState.isProvisioned && uiState.pocketMode == PocketMode.EOA && !uiState.backupVerified ->
                    OnboardingStep.SAVE_BACKUP
                else -> OnboardingStep.WELCOME
            }
        )
    }

    // Standard Wallet inputs
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var verifyPassword by remember { mutableStateOf("") }
    var backupFileSaved by remember { mutableStateOf(false) }
    var backupFileStatus by remember { mutableStateOf<String?>(null) }
    var showAdvancedBackupCopy by remember { mutableStateOf(false) }
    var pickedVerifyKitText by remember { mutableStateOf<String?>(null) }
    var pickedVerifyFileName by remember { mutableStateOf<String?>(null) }
    var showStartOverDialog by remember { mutableStateOf(false) }

    // Smart Wallet inputs
    var ledgerBackupOwner by remember { mutableStateOf("") }
    var factoryAddress by remember { mutableStateOf("") }
    var showSmartAdvanced by remember { mutableStateOf(false) }
    var recoveryDelaySecText by remember { mutableStateOf("0") }
    var accountSaltHex by remember {
        mutableStateOf("0x0000000000000000000000000000000000000000000000000000000000000001")
    }

    // Restore inputs
    var restoreKitText by remember { mutableStateOf("") }
    var restoreFileName by remember { mutableStateOf<String?>(null) }
    var showAdvancedPasteRestore by remember { mutableStateOf(false) }
    var restorePassword by remember { mutableStateOf("") }
    var fileIoError by remember { mutableStateOf<String?>(null) }

    // Native file saver for `Postkey-Backup.postkey` (off Main thread so cloud DocumentsProviders never ANR!)
    val saveBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val kit = uiState.pendingRecoveryKitJson
        if (kit.isNullOrBlank()) {
            fileIoError = "Backup data is not ready yet."
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(kit.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: error("Could not open selected file location")
                }
            }.onSuccess {
                backupFileSaved = true
                backupFileStatus = "Saved Postkey-Backup.postkey"
                fileIoError = null
            }.onFailure { err ->
                fileIoError = err.message ?: "Could not save backup file"
            }
        }
    }

    // Native file picker for verifying the saved `.postkey` file in Step 3 (off Main thread, 256 KB max)
    val pickVerifyBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    readBoundedUtf8BackupFile(context, uri)
                }
            }.onSuccess { text ->
                pickedVerifyKitText = text
                pickedVerifyFileName = uri.lastPathSegment?.substringAfterLast('/') ?: "Backup file selected"
                fileIoError = null
            }.onFailure { err ->
                fileIoError = err.message ?: "Could not read backup file"
            }
        }
    }

    // Native file picker for restoring an existing `.postkey` backup (off Main thread, 256 KB max)
    val pickRestoreBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    readBoundedUtf8BackupFile(context, uri)
                }
            }.onSuccess { text ->
                restoreKitText = text
                restoreFileName = uri.lastPathSegment?.substringAfterLast('/') ?: "Backup file selected"
                fileIoError = null
            }.onFailure { err ->
                fileIoError = err.message ?: "Could not read backup file"
            }
        }
    }

    // Move automatically into Save Backup once Standard Wallet creation succeeds
    LaunchedEffect(uiState.isProvisioned, uiState.backupVerified, uiState.pocketMode) {
        if (uiState.isProvisioned && uiState.pocketMode == PocketMode.EOA && !uiState.backupVerified &&
            step == OnboardingStep.CREATE_WALLET
        ) {
            step = OnboardingStep.SAVE_BACKUP
        }
    }

    val navigateBack: (() -> Unit)? = when (step) {
        OnboardingStep.WELCOME -> onCancel
        OnboardingStep.CREATE_WALLET -> ({ step = OnboardingStep.WELCOME })
        OnboardingStep.SAVE_BACKUP -> onCancel ?: ({ showStartOverDialog = true })
        OnboardingStep.VERIFY_BACKUP -> ({ step = OnboardingStep.SAVE_BACKUP })
        OnboardingStep.RESTORE_WALLET -> if (startInRestoreMode && onCancel != null) {
            onCancel
        } else if (!uiState.isKeyPermanentlyInvalidated) {
            ({ step = OnboardingStep.WELCOME })
        } else {
            onCancel
        }
    }

    BackHandler(enabled = navigateBack != null) {
        navigateBack?.invoke()
    }

    if (showStartOverDialog) {
        AlertDialog(
            onDismissRequest = { showStartOverDialog = false },
            containerColor = PostkeyColors.SurfaceElevated,
            title = { Text("Start Over?", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Your wallet has not been verified or funded yet. Starting over discards this temporary setup so you can choose another wallet type or backup password.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 13.sp
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showStartOverDialog = false
                        if (controller.startOverUnverifiedSetup()) {
                            backupFileSaved = false
                            backupFileStatus = null
                            pickedVerifyKitText = null
                            pickedVerifyFileName = null
                            step = OnboardingStep.WELCOME
                        }
                    }
                ) {
                    Text("Start Over")
                }
            },
            dismissButton = {
                TextButton(onClick = { showStartOverDialog = false }) {
                    Text("Keep Setup", color = PostkeyColors.TextSecondary)
                }
            }
        )
    }

    when (step) {
        OnboardingStep.WELCOME -> {
            AdaptivePageContainer(
                topBar = if (onCancel != null) {
                    { PostkeyTopBar(title = "Wallet Setup", onBack = onCancel) }
                } else {
                    null
                },
                bottomBar = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { step = OnboardingStep.CREATE_WALLET },
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                        ) {
                            Text("Continue", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                        }
                        TextButton(
                            onClick = { step = OnboardingStep.RESTORE_WALLET },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Restore existing wallet",
                                color = PostkeyColors.TextSecondary,
                                fontSize = 14.sp
                            )
                        }
                    }
                }
            ) {
                Spacer(Modifier.height(8.dp))
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .background(PostkeyColors.AccentBlueContainer, RoundedCornerShape(16.dp))
                        .border(1.dp, PostkeyColors.AccentBlue.copy(alpha = 0.4f), RoundedCornerShape(16.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Security,
                        contentDescription = null,
                        tint = PostkeyColors.AccentBlue,
                        modifier = Modifier.size(28.dp)
                    )
                }
                Text(
                    text = "Welcome to Postkey",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "A dedicated spending wallet for your AI agents. Every transfer requires your biometric approval, and your main savings stay outside Postkey.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp
                )
                StepDots(activeIndex = 0, total = 3)

                WalletChoiceCard(
                    title = "Standard Wallet",
                    subtitle = "Simple & works with Phantom, MetaMask, or any wallet",
                    badge = "Recommended",
                    selected = selectedMode == PocketMode.EOA,
                    onClick = { selectedMode = PocketMode.EOA }
                )
                WalletChoiceCard(
                    title = "Smart Wallet",
                    subtitle = "Hardware chip lock + Ledger backup",
                    badge = null,
                    selected = selectedMode == PocketMode.SMART_ACCOUNT,
                    onClick = { selectedMode = PocketMode.SMART_ACCOUNT }
                )
            }
        }

        OnboardingStep.CREATE_WALLET -> {
            val isEoa = selectedMode == PocketMode.EOA
            val strength = evaluatePasswordStrength(password)
            val canCreateEoa = password.length >= 12 &&
                password == confirmPassword &&
                biometricRunner != null &&
                !uiState.isBusy
            val canCreateSmart = ledgerBackupOwner.isNotBlank() && factoryAddress.isNotBlank() && !uiState.isBusy

            AdaptivePageContainer(
                topBar = {
                    PostkeyTopBar(
                        title = if (isEoa) "Create Backup Password" else "Set Up Smart Wallet",
                        subtitle = "Step 2 of 3",
                        onBack = { step = OnboardingStep.WELCOME }
                    )
                },
                bottomBar = {
                    if (isEoa) {
                        Button(
                            onClick = {
                                val runner = biometricRunner ?: return@Button
                                val passChars = password.toCharArray()
                                password = ""
                                confirmPassword = ""
                                scope.launch {
                                    val ok = controller.provisionStandardEoa(passChars, runner)
                                    if (ok) step = OnboardingStep.SAVE_BACKUP
                                }
                            },
                            enabled = canCreateEoa,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                        ) {
                            Text(
                                if (uiState.isBusy) "Creating Wallet…" else "Create Wallet",
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    } else {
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
                            enabled = canCreateSmart,
                            colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.HardwareGreen),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                        ) {
                            Text(
                                "Create Smart Wallet",
                                color = PostkeyColors.Background,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            ) {
                StepDots(activeIndex = 1, total = 3)
                if (isEoa) {
                    Text(
                        text = "Choose a strong password to lock your encrypted backup file. You'll need both your backup file and this password if you ever switch phones.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )
                    PostkeyCard {
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text("Backup Password (12+ characters)") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (password.isNotEmpty()) {
                            PasswordStrengthRow(strength = strength)
                        }
                        OutlinedTextField(
                            value = confirmPassword,
                            onValueChange = { confirmPassword = it },
                            label = { Text("Confirm Backup Password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (confirmPassword.isNotEmpty() && password != confirmPassword) {
                            Text(
                                "Passwords do not match yet.",
                                color = PostkeyColors.DangerRed,
                                fontSize = 12.sp
                            )
                        }
                    }
                } else {
                    Text(
                        text = "Your spending key stays locked inside your phone's security chip, with your Ledger as the recovery owner.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )
                    PostkeyCard {
                        OutlinedTextField(
                            value = ledgerBackupOwner,
                            onValueChange = { ledgerBackupOwner = it },
                            label = { Text("Ledger Backup Address (0x…)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = factoryAddress,
                            onValueChange = { factoryAddress = it },
                            label = { Text("Wallet Factory Address (0x…)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        TextButton(
                            onClick = { showSmartAdvanced = !showSmartAdvanced },
                            modifier = Modifier.align(Alignment.Start)
                        ) {
                            Text(
                                if (showSmartAdvanced) "Hide advanced options ▲" else "Advanced options ▼",
                                color = PostkeyColors.TextSecondary,
                                fontSize = 12.sp
                            )
                        }
                        if (showSmartAdvanced) {
                            OutlinedTextField(
                                value = recoveryDelaySecText,
                                onValueChange = { recoveryDelaySecText = it.filter { ch -> ch.isDigit() } },
                                label = { Text("Recovery Delay (seconds, 0–2592000)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = accountSaltHex,
                                onValueChange = { accountSaltHex = it },
                                label = { Text("Account Salt (0x + 64 hex)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }

                uiState.errorMessage?.let { err ->
                    Text(err, color = PostkeyColors.DangerRed, fontSize = 13.sp)
                }
            }
        }

        OnboardingStep.SAVE_BACKUP -> {
            AdaptivePageContainer(
                topBar = {
                    PostkeyTopBar(
                        title = "Save Your Backup",
                        subtitle = "Step 2 of 3",
                        onBack = navigateBack
                    )
                },
                bottomBar = {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (!backupFileSaved) {
                            Text(
                                text = "Save your backup file above first before continuing.",
                                color = PostkeyColors.WarningAmber,
                                fontSize = 12.sp
                            )
                        }
                        Button(
                            onClick = { step = OnboardingStep.VERIFY_BACKUP },
                            enabled = backupFileSaved,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                        ) {
                            Text(
                                "Continue to Quick Check",
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            ) {
                StepDots(activeIndex = 1, total = 3)
                PostkeyCard(
                    containerColor = PostkeyColors.SurfaceElevated,
                    borderColor = if (backupFileSaved) PostkeyColors.HardwareGreen else PostkeyColors.AccentBlue
                ) {
                    Text(
                        text = "Back up your wallet before adding funds",
                        color = PostkeyColors.TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Save your encrypted backup file to Files, Google Drive, or your password manager. Your receive address unlocks right after a quick password check.",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 13.sp,
                        lineHeight = 19.sp
                    )
                    uiState.pocketAddress?.let { addr ->
                        Text(
                            text = "New Wallet: ${formatCompactOwnAddress(addr)}",
                            color = PostkeyColors.TextMuted,
                            fontSize = 12.sp
                        )
                    }
                    Button(
                        onClick = { saveBackupLauncher.launch("Postkey-Backup.postkey") },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (backupFileSaved) PostkeyColors.HardwareGreen else PostkeyColors.AccentBlue
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Icon(
                            imageVector = if (backupFileSaved) Icons.Default.CheckCircle else Icons.Default.Download,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (backupFileSaved) "Saved — Save Another Copy" else "Save Backup File",
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    backupFileStatus?.let { status ->
                        Text(status, color = PostkeyColors.HardwareGreen, fontSize = 12.sp)
                    }
                }

                // Collapsed Advanced fallback (never dumps raw text onto the primary screen)
                PostkeyCard {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showAdvancedBackupCopy = !showAdvancedBackupCopy },
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Advanced",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            if (showAdvancedBackupCopy) "Hide ▲" else "Show ▼",
                            color = PostkeyColors.TextMuted,
                            fontSize = 12.sp
                        )
                    }
                    if (showAdvancedBackupCopy) {
                        Text(
                            "Prefer pasting into a password manager? Copy your encrypted backup text directly (marked sensitive on clipboard).",
                            color = PostkeyColors.TextMuted,
                            fontSize = 12.sp
                        )
                        OutlinedButton(
                            onClick = {
                                val kit = uiState.pendingRecoveryKitJson.orEmpty()
                                if (kit.isNotBlank()) {
                                    SensitiveClipboard.copySensitive(context, "Postkey Backup", kit)
                                    backupFileSaved = true
                                    backupFileStatus = "Copied encrypted backup (marked sensitive)"
                                }
                            },
                            enabled = !uiState.pendingRecoveryKitJson.isNullOrBlank(),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Copy Backup Text")
                        }
                        TextButton(
                            onClick = { step = OnboardingStep.RESTORE_WALLET },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Restore from an existing backup file instead", color = PostkeyColors.TextSecondary, fontSize = 12.sp)
                        }
                    }
                }

                fileIoError?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
                uiState.errorMessage?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
            }
        }

        OnboardingStep.VERIFY_BACKUP -> {
            AdaptivePageContainer(
                topBar = {
                    PostkeyTopBar(
                        title = "Quick Backup Check",
                        subtitle = "Step 3 of 3",
                        onBack = { step = OnboardingStep.SAVE_BACKUP }
                    )
                },
                bottomBar = {
                    Button(
                        onClick = {
                            val kitToVerify = pickedVerifyKitText ?: uiState.pendingRecoveryKitJson.orEmpty()
                            val passChars = verifyPassword.toCharArray()
                            verifyPassword = ""
                            scope.launch {
                                val ok = controller.verifyStandardBackupAsync(kitToVerify, passChars)
                                if (ok) {
                                    pickedVerifyKitText = null
                                    pickedVerifyFileName = null
                                    onFinishedOnboarding()
                                }
                            }
                        },
                        enabled = (backupFileSaved || !pickedVerifyKitText.isNullOrBlank()) &&
                            verifyPassword.isNotEmpty() &&
                            !uiState.isBusy,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                    ) {
                        Text("Unlock My Wallet", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            ) {
                StepDots(activeIndex = 2, total = 3)
                Text(
                    text = "Re-enter your backup password to confirm your backup unlocks properly. Once verified, your temporary copy on this phone is cleared and your Receive address unlocks.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp
                )
                PostkeyCard {
                    OutlinedTextField(
                        value = verifyPassword,
                        onValueChange = { verifyPassword = it },
                        label = { Text("Backup Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = { pickVerifyBackupLauncher.launch(arrayOf("*/*")) },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(pickedVerifyFileName ?: "Optionally verify using saved .postkey file")
                    }
                }

                fileIoError?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
                uiState.errorMessage?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
            }
        }

        OnboardingStep.RESTORE_WALLET -> {
            AdaptivePageContainer(
                topBar = {
                    PostkeyTopBar(
                        title = if (uiState.isKeyPermanentlyInvalidated) "Recover Wallet" else "Restore Wallet",
                        onBack = navigateBack
                    )
                },
                bottomBar = {
                    Button(
                        onClick = {
                            val runner = biometricRunner ?: return@Button
                            val kitSnapshot = restoreKitText
                            val passChars = restorePassword.toCharArray()
                            restoreKitText = ""
                            restoreFileName = null
                            restorePassword = ""
                            scope.launch {
                                val ok = controller.recoverEoaFromKit(kitSnapshot, passChars, runner)
                                if (ok) onFinishedOnboarding()
                            }
                        },
                        enabled = restoreKitText.isNotBlank() &&
                            restorePassword.isNotEmpty() &&
                            biometricRunner != null &&
                            !uiState.isBusy,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                    ) {
                        Text(
                            if (uiState.isBusy) "Restoring…" else "Restore Wallet",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            ) {
                Text(
                    text = if (uiState.isKeyPermanentlyInvalidated) {
                        "Your phone's biometrics changed. Pick your saved Postkey backup file and enter your backup password to restore access offline."
                    } else {
                        "Pick your saved Postkey backup file and enter your backup password. Works completely offline."
                    },
                    color = PostkeyColors.TextSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp
                )
                PostkeyCard {
                    OutlinedButton(
                        onClick = { pickRestoreBackupLauncher.launch(arrayOf("*/*")) },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(restoreFileName ?: "Choose Backup File (.postkey)")
                    }
                    OutlinedTextField(
                        value = restorePassword,
                        onValueChange = { restorePassword = it },
                        label = { Text("Backup Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    TextButton(
                        onClick = { showAdvancedPasteRestore = !showAdvancedPasteRestore },
                        modifier = Modifier.align(Alignment.Start)
                    ) {
                        Text(
                            if (showAdvancedPasteRestore) "Hide paste option ▲" else "Paste backup text instead (Advanced) ▼",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                    if (showAdvancedPasteRestore) {
                        OutlinedTextField(
                            value = restoreKitText,
                            onValueChange = { restoreKitText = it },
                            label = { Text("Backup Text") },
                            minLines = 3,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                fileIoError?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
                uiState.errorMessage?.let { Text(it, color = PostkeyColors.DangerRed, fontSize = 13.sp) }
            }
        }
    }
}

@Composable
private fun StepDots(activeIndex: Int, total: Int) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        repeat(total) { idx ->
            Box(
                modifier = Modifier
                    .height(6.dp)
                    .width(if (idx == activeIndex) 24.dp else 8.dp)
                    .background(
                        if (idx <= activeIndex) PostkeyColors.AccentBlue else PostkeyColors.Border,
                        CircleShape
                    )
            )
        }
    }
}

@Composable
private fun WalletChoiceCard(
    title: String,
    subtitle: String,
    badge: String?,
    selected: Boolean,
    onClick: () -> Unit
) {
    val border = if (selected) PostkeyColors.AccentBlue else PostkeyColors.Border
    val bg = if (selected) PostkeyColors.SurfaceElevated else PostkeyColors.Surface
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(bg, RoundedCornerShape(16.dp))
            .border(if (selected) 2.dp else 1.dp, border, RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .background(
                    if (selected) PostkeyColors.AccentBlueContainer else PostkeyColors.NeutralBadgeBg,
                    RoundedCornerShape(12.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.AccountBalanceWallet,
                contentDescription = null,
                tint = if (selected) PostkeyColors.AccentBlue else PostkeyColors.TextSecondary,
                modifier = Modifier.size(20.dp)
            )
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = title,
                    color = PostkeyColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
                if (badge != null) {
                    Text(
                        text = badge,
                        color = PostkeyColors.HardwareGreen,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .background(PostkeyColors.HardwareGreenContainer, RoundedCornerShape(6.dp))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }
            Text(
                text = subtitle,
                color = PostkeyColors.TextSecondary,
                fontSize = 13.sp,
                lineHeight = 18.sp
            )
        }
    }
}

private enum class PasswordStrength(val label: String) {
    TOO_SHORT("Too short (need 12+ characters)"),
    GOOD("Good"),
    STRONG("Strong")
}

private fun evaluatePasswordStrength(password: String): PasswordStrength {
    if (password.length < 12) return PasswordStrength.TOO_SHORT
    val classes = listOf(
        password.any { it.isLowerCase() },
        password.any { it.isUpperCase() },
        password.any { it.isDigit() },
        password.any { !it.isLetterOrDigit() }
    ).count { it }
    return if (password.length >= 16 || classes >= 3) PasswordStrength.STRONG else PasswordStrength.GOOD
}

@Composable
private fun PasswordStrengthRow(strength: PasswordStrength) {
    val color = when (strength) {
        PasswordStrength.TOO_SHORT -> PostkeyColors.DangerRed
        PasswordStrength.GOOD -> PostkeyColors.WarningAmber
        PasswordStrength.STRONG -> PostkeyColors.HardwareGreen
    }
    Text(
        text = "Strength: ${strength.label}",
        color = color,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium
    )
}

private const val MAX_BACKUP_FILE_BYTES = 256 * 1024

/**
 * Reads a user-selected `.postkey` backup file with a strict 256 KB upper bound so arbitrarily large
 * files selected via `OpenDocument` can never cause an OOM crash (#130.5).
 */
private fun readBoundedUtf8BackupFile(context: android.content.Context, uri: android.net.Uri): String {
    val stream = context.contentResolver.openInputStream(uri)
        ?: error("Could not read selected file")
    stream.use { input ->
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > MAX_BACKUP_FILE_BYTES) {
                throw IllegalArgumentException("Backup file is too large (maximum 256 KB)")
            }
            out.write(buf, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }
}
