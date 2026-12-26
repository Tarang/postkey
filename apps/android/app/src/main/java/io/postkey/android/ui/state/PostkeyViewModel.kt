package io.postkey.android.ui.state

import io.postkey.android.bridge.AuthLogEntry
import io.postkey.android.bridge.AuthLogHead
import io.postkey.android.bridge.PocketMode
import io.postkey.android.data.AddressBookEntry
import io.postkey.android.data.AgentTokenSummaryDto
import io.postkey.android.data.AllowedOAuthScopes
import io.postkey.android.data.ApprovalExecutionResult
import io.postkey.android.data.ChainRpcConfig
import io.postkey.android.data.DecodedInboxApproval
import io.postkey.android.data.FreezeOperationResult
import io.postkey.android.data.MintedAgentTokenResponse
import io.postkey.android.data.PairedWorkerConfig
import io.postkey.android.data.PendingOAuthConsentDto
import io.postkey.android.data.PendingPairingSession
import io.postkey.android.data.PostkeyRepository
import io.postkey.android.data.PushEventBus
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.security.HardwareSecurityLevel
import io.postkey.android.security.PendingBroadcastTx
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.WebSocket

data class PostkeyUiState(
    val isProvisioned: Boolean = false,
    val pocketMode: PocketMode? = null,
    val pocketAddress: String? = null,
    val backupVerified: Boolean = false,
    val hardwareSecurityLevel: HardwareSecurityLevel = HardwareSecurityLevel.UNINITIALIZED,
    val isKeyPermanentlyInvalidated: Boolean = false,
    val backupOwnerAddress: String? = null,
    /** Temporarily visible ONLY before backup verification passes, then purged from disk. */
    val pendingRecoveryKitJson: String? = null,
    val verificationChallengeIndices: List<Int> = emptyList(),
    val pairedWorker: PairedWorkerConfig? = null,
    val pendingPairingSession: PendingPairingSession? = null,
    val isLocallyFrozen: Boolean = false,
    val freezeReason: String? = null,
    val mutedAgentIds: Set<String> = emptySet(),
    val residualPendingTxs: List<PendingBroadcastTx> = emptyList(),
    val pendingApprovals: List<DecodedInboxApproval> = emptyList(),
    val selectedApproval: DecodedInboxApproval? = null,
    val pendingConsents: List<PendingOAuthConsentDto> = emptyList(),
    val agentTokens: List<AgentTokenSummaryDto> = emptyList(),
    /** Ephemeral one-time API key returned from POST /v1/device/tokens; held in RAM only, never persisted. */
    val lastMintedToken: MintedAgentTokenResponse? = null,
    val contacts: List<AddressBookEntry> = emptyList(),
    val authLogEntries: List<AuthLogEntry> = emptyList(),
    val localChainIntegrityOk: Boolean = true,
    val lastVerifiedWorkerHead: AuthLogHead? = null,
    val workerHeadVerified: Boolean = false,
    val deviceId: String? = null,
    val kemKeyVersion: Long = 1L,
    val wsConnected: Boolean = false,
    val chainRpcConfigs: List<ChainRpcConfig> = emptyList(),
    val statusBannerMessage: String? = null,
    val errorMessage: String? = null,
    val isBusy: Boolean = false
) {
    /** Persistent warning badge required whenever spending key fell back to TEE. */
    val showTeeFallbackBadge: Boolean
        get() = hardwareSecurityLevel == HardwareSecurityLevel.TEE_FALLBACK

    /** Funding / Receive QR is strictly locked until Standard Pocket passes backup restore verification. */
    val canShowReceiveAddress: Boolean
        get() = isProvisioned && backupVerified && !isKeyPermanentlyInvalidated

    /** MCP server endpoint URL ready to paste into Grok, Claude, OpenClaw, or CLI. */
    val mcpServerUrl: String?
        get() = pairedWorker?.workerUrl?.trimEnd('/')?.plus("/mcp")
}

/**
 * Pure Kotlin state coordinator for all Postkey Android screens (testable directly on JVM!).
 */
class PostkeyAppController(
    private val repository: PostkeyRepository,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
) {
    private val _uiState = MutableStateFlow(snapshotState())
    val uiState: StateFlow<PostkeyUiState> = _uiState.asStateFlow()

    private var pollingJob: Job? = null
    private var pushBusJob: Job? = null
    private var activeWebSocket: WebSocket? = null

    init {
        observePushEvents()
    }

    fun refreshLocalSnapshot() {
        runCatching { repository.spendingKeyManager.refreshHardwareSecurityStatus() }
        _uiState.update { current ->
            snapshotState().copy(
                pendingApprovals = current.pendingApprovals,
                selectedApproval = current.selectedApproval,
                pendingConsents = current.pendingConsents,
                agentTokens = current.agentTokens,
                lastMintedToken = current.lastMintedToken,
                pendingPairingSession = current.pendingPairingSession,
                wsConnected = current.wsConnected,
                statusBannerMessage = current.statusBannerMessage,
                errorMessage = current.errorMessage
            )
        }
    }

    fun clearMessages() {
        _uiState.update { it.copy(statusBannerMessage = null, errorMessage = null) }
    }

    // --- Onboarding ---

    suspend fun provisionStandardEoa(passphrase: CharArray, biometricRunner: BiometricCryptoRunner): Boolean {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            withContext(Dispatchers.Default) {
                repository.spendingKeyManager.provisionStandardEoaPocket(passphrase, biometricRunner)
                repository.deviceKeyManager.ensureProvisioned()
                repository.authLogStore.append("POCKET_PROVISIONED_EOA", details = "mode=eoa")
            }
            _uiState.update {
                snapshotState().copy(
                    statusBannerMessage = "Standard Wallet created. Save your backup before adding funds."
                )
            }
            true
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Failed to create wallet") }
            false
        }
    }

    suspend fun verifyStandardBackupAsync(kitJson: String, passphrase: CharArray): Boolean {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        val ok = withContext(Dispatchers.Default) {
            verifyStandardBackup(kitJson, passphrase)
        }
        if (!ok) {
            _uiState.update { it.copy(isBusy = false) }
        }
        return ok
    }

    /**
     * Allows returning to onboarding Step 1 during first-time setup BEFORE backup verification.
     * Refuses to clear any already-verified wallet (#144.2).
     */
    fun startOverUnverifiedSetup(): Boolean {
        val cleared = repository.spendingKeyManager.clearUnverifiedPocket()
        if (cleared) {
            repository.authLogStore.append("UNVERIFIED_SETUP_RESET", details = "User restarted setup before backup check")
            _uiState.update { snapshotState() }
        }
        return cleared
    }

    fun verifyStandardBackup(kitJson: String, passphrase: CharArray): Boolean {
        _uiState.update { it.copy(errorMessage = null) }
        return try {
            val ok = repository.spendingKeyManager.verifyStandardBackupBeforeFunding(kitJson, passphrase)
            if (ok) {
                repository.authLogStore.append("BACKUP_VERIFIED", details = "Offline Argon2id restore confirmed")
                _uiState.update {
                    snapshotState().copy(
                        statusBannerMessage = "Backup verified! Receive address is now unlocked."
                    )
                }
            } else {
                _uiState.update { it.copy(errorMessage = "Backup verification failed — passphrase or kit did not match pocket address.") }
            }
            ok
        } catch (e: Exception) {
            _uiState.update { it.copy(errorMessage = e.message ?: "Backup verification error") }
            false
        }
    }

    fun provisionSmartAccount(
        ledgerStaxBackupOwner: String,
        factoryAddress: String,
        recoveryDelaySec: Long = 0L,
        accountSaltHex: String
    ): Boolean {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            repository.spendingKeyManager.provisionSmartAccountPocket(
                backupOwnerLedgerAddress = ledgerStaxBackupOwner,
                factoryAddress = factoryAddress,
                recoveryDelaySec = recoveryDelaySec,
                accountSaltHex = accountSaltHex
            )
            repository.deviceKeyManager.ensureProvisioned()
            // Automatically add Ledger Stax backup owner to local Address Book as External Vault!
            repository.addressBookStore.addOrUpdateContact(
                label = "Ledger Stax Vault",
                address = ledgerStaxBackupOwner,
                isExternalVault = true,
                note = "Smart Pocket backup recovery owner"
            )
            repository.authLogStore.append(
                action = "POCKET_PROVISIONED_SMART_P256",
                details = "backup_owner=$ledgerStaxBackupOwner"
            )
            _uiState.update {
                snapshotState().copy(
                    statusBannerMessage = "Smart Pocket created with hardware P-256 + Ledger Stax recovery owner."
                )
            }
            true
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Smart Pocket setup failed") }
            false
        }
    }

    suspend fun reExportRecoveryKit(passphrase: CharArray, biometricRunner: BiometricCryptoRunner): String? {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            val kit = withContext(Dispatchers.Default) {
                repository.spendingKeyManager.exportRecoveryKitOnDemand(
                    passphrase = passphrase,
                    safetyStore = repository.safetyStore,
                    biometricRunner = biometricRunner
                )
            }
            _uiState.update { it.copy(isBusy = false, statusBannerMessage = "Backup ready to save (not stored on phone).") }
            kit
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Backup export failed") }
            null
        }
    }

    suspend fun recoverEoaFromKit(
        kitJson: String,
        passphrase: CharArray,
        biometricRunner: BiometricCryptoRunner
    ): Boolean {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            withContext(Dispatchers.Default) {
                repository.spendingKeyManager.recoverStandardEoaFromRecoveryKit(kitJson, passphrase, biometricRunner)
                repository.authLogStore.append("EOA_RECOVERED_OFFLINE", details = "Restored from offline backup")
            }
            _uiState.update {
                snapshotState().copy(statusBannerMessage = "Wallet restored and secured with biometrics.")
            }
            true
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Restore failed") }
            false
        }
    }

    // --- Pairing ---

    suspend fun startPairing(qrJson: String): Boolean {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            val session = repository.initiatePairingChallenge(qrJson)
            _uiState.update {
                it.copy(
                    isBusy = false,
                    pendingPairingSession = session,
                    statusBannerMessage = "Verify pairing commitment code matches your CLI before confirming."
                )
            }
            true
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Pairing challenge failed") }
            false
        }
    }

    suspend fun confirmPairing(biometricRunner: BiometricCryptoRunner): Boolean {
        val session = _uiState.value.pendingPairingSession ?: return false
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return try {
            repository.confirmPairing(session, biometricRunner)
            _uiState.update {
                snapshotState().copy(
                    pendingPairingSession = null,
                    statusBannerMessage = "Paired with Worker ${session.qr.workerId}"
                )
            }
            startLiveInbox()
            true
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, errorMessage = e.message ?: "Pairing confirmation failed") }
            false
        }
    }

    fun cancelPendingPairing() {
        _uiState.update { it.copy(pendingPairingSession = null) }
    }

    // --- Push-Independent Live Inbox (Polling + Foreground WebSocket) ---

    fun startLiveInbox() {
        if (pollingJob?.isActive == true) return
        pollingJob = scope.launch {
            while (isActive) {
                if (repository.isPaired) {
                    refreshInboxOnce(runSecondaryRpcChecks = false)
                    ensureForegroundWebSocket()
                }
                delay(15_000L)
            }
        }
    }

    fun stopLiveInbox() {
        pollingJob?.cancel()
        pollingJob = null
        activeWebSocket?.close(1000, "App backgrounded")
        activeWebSocket = null
        _uiState.update { it.copy(wsConnected = false) }
    }

    suspend fun refreshInboxOnce(runSecondaryRpcChecks: Boolean = false) {
        val cfg = repository.currentPairedWorker ?: return
        runCatching {
            val inbox = repository.workerApi.fetchInbox(cfg)
            val decodedList = inbox.pendingApprovals.map { dto ->
                repository.decodePendingApprovalLocally(dto, cfg, runSecondaryRpcChecks)
            }
            inbox.eventHead?.let { head ->
                repository.authLogStore.verifyAndRecordWorkerHead(
                    workerHead = head,
                    workerId = cfg.workerId,
                    workerEd25519Hex = cfg.workerPubEd25519,
                    workerMldsa65Hex = cfg.workerPubMldsa65,
                    deviceKeyManager = repository.deviceKeyManager
                )
            }
            var triggerReverifyFor: DecodedInboxApproval? = null
            _uiState.update { current ->
                val updatedSelected = current.selectedApproval?.let { sel ->
                    val fresh = decodedList.firstOrNull { it.dto.approvalId == sel.dto.approvalId }
                    when {
                        fresh == null -> null
                        // CRITICAL (#79 Finding 3): NEVER downgrade an already-verified selectedApproval
                        // with an unverified poll copy (would wipe PRICE_DEVIATION hard-blocks & USD checks!).
                        sel.secondaryChecksCompleted && !fresh.secondaryChecksCompleted &&
                            fresh.displayModel.sequence == sel.displayModel.sequence -> sel
                        else -> {
                            if (!fresh.secondaryChecksCompleted) {
                                triggerReverifyFor = fresh
                            }
                            fresh
                        }
                    }
                }
                current.copy(
                    pendingApprovals = decodedList,
                    selectedApproval = updatedSelected,
                    pendingConsents = inbox.pendingConsents,
                    lastVerifiedWorkerHead = repository.authLogStore.lastVerifiedWorkerHead,
                    workerHeadVerified = repository.authLogStore.isWorkerHeadVerified,
                    localChainIntegrityOk = repository.authLogStore.verifyChainIntegrity()
                )
            }
            triggerReverifyFor?.let { openApprovalForReview(it) }
        }.onFailure { err ->
            _uiState.update { it.copy(errorMessage = "Inbox refresh: ${err.message}") }
        }
    }

    fun openApprovalForReview(approval: DecodedInboxApproval) {
        _uiState.update { it.copy(selectedApproval = approval, errorMessage = null) }
        if (approval.secondaryChecksCompleted) return
        // Run secondary independent RPC & price sanity check when opening approval sheet;
        // Biometric Approve remains disabled until `secondaryChecksCompleted == true` (#79 Finding 3).
        val cfg = repository.currentPairedWorker
        if (cfg != null) {
            scope.launch {
                val enriched = repository.decodePendingApprovalLocally(
                    dto = approval.dto,
                    config = cfg,
                    runSecondaryRpcChecks = true
                )
                _uiState.update { current ->
                    val active = current.selectedApproval
                    if (active != null &&
                        active.dto.approvalId == approval.dto.approvalId &&
                        active.displayModel.sequence == approval.displayModel.sequence
                    ) {
                        current.copy(selectedApproval = enriched)
                    } else {
                        current
                    }
                }
            }
        }
    }

    fun dismissApprovalSheet() {
        _uiState.update { it.copy(selectedApproval = null) }
    }

    suspend fun requoteSelectedApproval() {
        val selected = _uiState.value.selectedApproval ?: return
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        runCatching {
            repository.requoteAndDecodeApproval(selected)
        }.onSuccess { refreshed ->
            _uiState.update { current ->
                current.copy(
                    isBusy = false,
                    selectedApproval = refreshed,
                    statusBannerMessage = if (refreshed.displayModel.canApprove) {
                        "Fresh quote verified (seq #${refreshed.displayModel.sequence}, reviewed bounds preserved)."
                    } else {
                        null
                    },
                    errorMessage = if (!refreshed.displayModel.canApprove) {
                        refreshed.displayModel.hardBlockedReasons.joinToString("; ")
                    } else {
                        null
                    }
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Requote failed") }
        }
    }

    suspend fun approveSelected(biometricRunner: BiometricCryptoRunner): ApprovalExecutionResult {
        val selected = _uiState.value.selectedApproval
            ?: return ApprovalExecutionResult.Failed("No approval selected")
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        val result = repository.approveAndDirectBroadcast(selected, biometricRunner)
        when (result) {
            is ApprovalExecutionResult.BroadcastSubmitted -> {
                _uiState.update {
                    snapshotState().copy(
                        pendingApprovals = it.pendingApprovals.filterNot { item ->
                            item.dto.approvalId == selected.dto.approvalId
                        },
                        selectedApproval = null,
                        statusBannerMessage = "Broadcast submitted directly from phone: ${result.txHash.take(14)}…"
                    )
                }
            }

            is ApprovalExecutionResult.SubmissionUnknown -> {
                _uiState.update {
                    snapshotState().copy(
                        selectedApproval = null,
                        errorMessage = "SUBMISSION UNKNOWN (DO NOT RETRY): ${result.reason}. Reconciling on-chain."
                    )
                }
            }

            is ApprovalExecutionResult.Failed -> {
                _uiState.update {
                    snapshotState().copy(
                        pendingApprovals = it.pendingApprovals,
                        selectedApproval = selected,
                        errorMessage = result.message
                    )
                }
            }
        }
        return result
    }

    suspend fun rejectSelected(reasonCode: String = "USER_REJECTED") {
        val selected = _uiState.value.selectedApproval ?: return
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        runCatching {
            repository.rejectApproval(selected.dto.approvalId, reasonCode)
        }
        _uiState.update {
            snapshotState().copy(
                pendingApprovals = it.pendingApprovals.filterNot { item ->
                    item.dto.approvalId == selected.dto.approvalId
                },
                selectedApproval = null,
                statusBannerMessage = "Request ${selected.displayModel.requestCode} rejected (spending key untouched)."
            )
        }
    }

    // --- OAuth Agent Consent ---

    suspend fun decideConsent(consent: PendingOAuthConsentDto, approve: Boolean) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        runCatching {
            repository.decideOAuthConsent(consent, approve)
        }.onSuccess {
            _uiState.update { current ->
                snapshotState().copy(
                    pendingApprovals = current.pendingApprovals,
                    selectedApproval = current.selectedApproval,
                    pendingConsents = current.pendingConsents.filterNot { c -> c.consentId == consent.consentId },
                    agentTokens = current.agentTokens,
                    lastMintedToken = current.lastMintedToken,
                    wsConnected = current.wsConnected,
                    statusBannerMessage = if (approve) {
                        "Approved access for ${consent.clientName}"
                    } else {
                        "Denied access for ${consent.clientName}"
                    }
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Sign-in request failed") }
        }
    }

    // --- Offline Panic Freeze & Agent Mute ---

    suspend fun engagePanicFreeze(reason: String = "Manual Panic Freeze"): FreezeOperationResult {
        val result = repository.engagePanicFreeze(reason)
        _uiState.update { current ->
            snapshotState().copy(
                pendingApprovals = current.pendingApprovals,
                selectedApproval = current.selectedApproval,
                pendingConsents = current.pendingConsents,
                agentTokens = current.agentTokens,
                lastMintedToken = current.lastMintedToken,
                wsConnected = current.wsConnected,
                statusBannerMessage = if (result.coordinatorSynced) {
                    "Wallet frozen on phone and server."
                } else {
                    "Wallet frozen offline on this phone."
                }
            )
        }
        return result
    }

    suspend fun liftPanicFreeze(): FreezeOperationResult {
        val result = repository.liftPanicFreeze()
        _uiState.update { current ->
            snapshotState().copy(
                pendingApprovals = current.pendingApprovals,
                selectedApproval = current.selectedApproval,
                pendingConsents = current.pendingConsents,
                agentTokens = current.agentTokens,
                lastMintedToken = current.lastMintedToken,
                wsConnected = current.wsConnected,
                statusBannerMessage = "Wallet unfrozen."
            )
        }
        return result
    }

    suspend fun toggleAgentMute(agentId: String, muted: Boolean) {
        repository.setAgentMuted(agentId, muted)
        _uiState.update { current ->
            snapshotState().copy(
                pendingApprovals = current.pendingApprovals,
                selectedApproval = current.selectedApproval,
                pendingConsents = current.pendingConsents,
                agentTokens = current.agentTokens,
                lastMintedToken = current.lastMintedToken,
                wsConnected = current.wsConnected,
                statusBannerMessage = if (muted) "Paused $agentId" else "Unpaused $agentId"
            )
        }
    }

    // --- Address Book ---

    fun addAddressBookContact(label: String, address: String, isExternalVault: Boolean, note: String = "") {
        runCatching {
            repository.addressBookStore.addOrUpdateContact(label, address, isExternalVault, note)
        }.onSuccess {
            _uiState.update { current ->
                snapshotState().copy(
                    pendingApprovals = current.pendingApprovals,
                    selectedApproval = current.selectedApproval,
                    pendingConsents = current.pendingConsents,
                    agentTokens = current.agentTokens,
                    lastMintedToken = current.lastMintedToken,
                    wsConnected = current.wsConnected,
                    statusBannerMessage = "Saved $label to Address Book"
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(errorMessage = err.message ?: "Invalid contact") }
        }
    }

    fun removeAddressBookContact(id: String) {
        repository.addressBookStore.removeContact(id)
        refreshLocalSnapshot()
    }

    // --- Direct Broadcast RPC & Self-Hosted SwapGuard Config (#79 Finding 4) ---

    fun updateChainRpcConfig(
        chainId: Long,
        primaryRpcUrl: String,
        secondaryRpcUrl: String,
        bundlerUrl: String?,
        swapGuardAddress: String?
    ) {
        runCatching {
            val existing = repository.broadcastClient.getConfig(chainId)
            val updated = existing.copy(
                primaryRpcUrl = primaryRpcUrl.trim(),
                secondaryRpcUrl = secondaryRpcUrl.trim(),
                bundlerUrl = bundlerUrl?.trim()?.takeIf { it.isNotEmpty() },
                swapGuardAddress = swapGuardAddress?.trim()?.takeIf { it.isNotEmpty() }
            )
            repository.broadcastClient.updateChainConfig(updated)
            updated
        }.onSuccess { updated ->
            _uiState.update { current ->
                snapshotState().copy(
                    pendingApprovals = current.pendingApprovals,
                    selectedApproval = current.selectedApproval,
                    pendingConsents = current.pendingConsents,
                    agentTokens = current.agentTokens,
                    lastMintedToken = current.lastMintedToken,
                    wsConnected = current.wsConnected,
                    statusBannerMessage = "Saved ${updated.name} RPC & SwapGuard configuration"
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(errorMessage = err.message ?: "Invalid RPC / SwapGuard configuration") }
        }
    }

    // --- Device Key Rotation ---

    suspend fun rotateDeviceKem() {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        runCatching {
            repository.rotateDeviceKemAndSync()
        }.onSuccess { newVersion ->
            _uiState.update { current ->
                snapshotState().copy(
                    pendingApprovals = current.pendingApprovals,
                    selectedApproval = current.selectedApproval,
                    pendingConsents = current.pendingConsents,
                    agentTokens = current.agentTokens,
                    lastMintedToken = current.lastMintedToken,
                    wsConnected = current.wsConnected,
                    statusBannerMessage = "Rotated device encryption key to v$newVersion"
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "KEM rotation failed") }
        }
    }

    fun exportAuthReceiptsJson(): String = repository.authLogStore.exportReceiptsJson()

    // --- Connect AI (MCP Agent Tokens) ---

    suspend fun refreshAgentTokens() {
        if (!repository.isPaired) return
        runCatching {
            repository.listAgentTokens()
        }.onSuccess { tokens ->
            _uiState.update { it.copy(agentTokens = tokens) }
        }.onFailure { err ->
            _uiState.update { it.copy(errorMessage = err.message ?: "Could not load connected AI agents") }
        }
    }

    suspend fun mintAgentToken(
        name: String,
        clientId: String? = null,
        scopes: List<String> = AllowedOAuthScopes.DEFAULT_AGENT_SCOPES
    ): MintedAgentTokenResponse? {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        return runCatching {
            val minted = repository.mintAgentToken(name = name, clientId = clientId, scopes = scopes)
            val updatedList = runCatching { repository.listAgentTokens() }.getOrElse { _uiState.value.agentTokens }
            minted to updatedList
        }.fold(
            onSuccess = { (minted, updatedList) ->
                _uiState.update { current ->
                    snapshotState().copy(
                        pendingApprovals = current.pendingApprovals,
                        selectedApproval = current.selectedApproval,
                        pendingConsents = current.pendingConsents,
                        agentTokens = updatedList,
                        lastMintedToken = minted,
                        wsConnected = current.wsConnected,
                        statusBannerMessage = "API key created for ${minted.name}. Copy it now — it is shown once."
                    )
                }
                minted
            },
            onFailure = { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Could not add AI agent") }
                null
            }
        )
    }

    fun clearLastMintedToken() {
        _uiState.update { it.copy(lastMintedToken = null) }
    }

    suspend fun revokeAgentToken(tokenId: String) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        runCatching {
            repository.revokeAgentToken(tokenId)
            repository.listAgentTokens()
        }.onSuccess { updatedList ->
            _uiState.update { current ->
                snapshotState().copy(
                    pendingApprovals = current.pendingApprovals,
                    selectedApproval = current.selectedApproval,
                    pendingConsents = current.pendingConsents,
                    agentTokens = updatedList,
                    lastMintedToken = current.lastMintedToken?.takeUnless { it.tokenId == tokenId },
                    wsConnected = current.wsConnected,
                    statusBannerMessage = "Agent access revoked immediately"
                )
            }
        }.onFailure { err ->
            _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Could not revoke agent") }
        }
    }

    private suspend fun ensureForegroundWebSocket() {
        if (activeWebSocket != null) return
        val cfg = repository.currentPairedWorker ?: return
        runCatching {
            val ticket = repository.workerApi.requestWsTicket(cfg)
            activeWebSocket = repository.workerApi.openWebSocketWithTicket(
                config = cfg,
                ticketResponse = ticket,
                onEvent = {
                    scope.launch { refreshInboxOnce(runSecondaryRpcChecks = false) }
                },
                onStateChanged = { connected, _ ->
                    if (!connected) activeWebSocket = null
                    _uiState.update { it.copy(wsConnected = connected) }
                }
            )
        }
    }

    private fun observePushEvents() {
        pushBusJob = scope.launch {
            launch {
                PushEventBus.inboxWakeup.collect {
                    refreshInboxOnce(runSecondaryRpcChecks = false)
                }
            }
            launch {
                PushEventBus.fcmTokenRotated.collect { fcmToken ->
                    val cfg = repository.currentPairedWorker ?: return@collect
                    runCatching { repository.workerApi.registerPushToken(cfg, fcmToken) }
                }
            }
        }
    }

    private fun snapshotState(): PostkeyUiState {
        val pocket = repository.spendingKeyManager.currentRecord
        val safety = repository.safetyStore.state
        val devPubs = repository.deviceKeyManager.currentPublicKeys
        return PostkeyUiState(
            isProvisioned = pocket != null,
            pocketMode = pocket?.pocketMode,
            pocketAddress = pocket?.pocketAddress,
            backupVerified = pocket?.backupVerified == true,
            hardwareSecurityLevel = pocket?.hardwareSecurityLevel ?: HardwareSecurityLevel.UNINITIALIZED,
            isKeyPermanentlyInvalidated = pocket?.isKeyPermanentlyInvalidated == true,
            backupOwnerAddress = pocket?.backupOwnerAddress,
            pendingRecoveryKitJson = pocket?.pendingRecoveryKitJson,
            verificationChallengeIndices = pocket?.verificationChallengeIndices ?: emptyList(),
            pairedWorker = repository.currentPairedWorker,
            isLocallyFrozen = safety.isLocallyFrozen,
            freezeReason = safety.freezeReason,
            mutedAgentIds = safety.mutedAgentIds,
            residualPendingTxs = safety.pendingBroadcastTxs,
            contacts = repository.addressBookStore.contacts,
            authLogEntries = repository.authLogStore.entries,
            localChainIntegrityOk = repository.authLogStore.verifyChainIntegrity(),
            lastVerifiedWorkerHead = repository.authLogStore.lastVerifiedWorkerHead,
            workerHeadVerified = repository.authLogStore.isWorkerHeadVerified,
            deviceId = devPubs?.deviceId,
            kemKeyVersion = devPubs?.kemKeyVersion ?: 1L,
            chainRpcConfigs = repository.broadcastClient.listChainConfigs()
        )
    }
}
