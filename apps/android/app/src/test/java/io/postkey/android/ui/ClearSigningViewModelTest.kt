package io.postkey.android.ui

import io.postkey.android.FakeBiometricCryptoRunner
import io.postkey.android.FakeKeystoreBackend
import io.postkey.android.FakePostkeyCoreBridge
import io.postkey.android.bridge.ApprovalState
import io.postkey.android.bridge.DecryptedApprovalPayload
import io.postkey.android.bridge.PolicyWarning
import io.postkey.android.bridge.SupportedIntent
import io.postkey.android.data.AddressBookStore
import io.postkey.android.data.ApprovalExecutionResult
import io.postkey.android.data.AuthorizationLogStore
import io.postkey.android.data.DecodedInboxApproval
import io.postkey.android.data.DirectBroadcastClient
import io.postkey.android.data.LocalNonceManager
import io.postkey.android.data.PairedWorkerConfig
import io.postkey.android.data.PendingApprovalDto
import io.postkey.android.data.PostkeyRepository
import io.postkey.android.data.SealedApprovalEnvelopeDto
import io.postkey.android.data.WorkerApiClient
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.InMemoryVaultBlobStorage
import io.postkey.android.security.LocalSafetyStore
import io.postkey.android.security.SpendingKeyManager
import io.postkey.android.ui.state.PostkeyAppController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClearSigningViewModelTest {

    private fun createTestFixture(strongBoxAvailable: Boolean = true): Triple<PostkeyRepository, PostkeyAppController, FakePostkeyCoreBridge> {
        val ks = FakeKeystoreBackend(strongBoxAvailable = strongBoxAvailable)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val spending = SpendingKeyManager(ks, storage, bridge)
        val device = DeviceKeyManager(ks, storage, bridge)
        val safety = LocalSafetyStore(storage)
        val book = AddressBookStore(storage)
        val log = AuthorizationLogStore(storage)
        val nonce = LocalNonceManager(storage)
        val workerApi = WorkerApiClient(device)
        val broadcast = DirectBroadcastClient()
        val repo = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = spending,
            deviceKeyManager = device,
            safetyStore = safety,
            addressBookStore = book,
            authLogStore = log,
            nonceManager = nonce,
            workerApi = workerApi,
            broadcastClient = broadcast,
            storage = storage
        )
        val controller = PostkeyAppController(repo, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined))
        return Triple(repo, controller, bridge)
    }

    private val testWorkerConfig = PairedWorkerConfig(
        workerUrl = "https://postkey.example.workers.dev",
        workerId = "wrk_test_1",
        workerPubEd25519 = "ed_pub",
        workerPubMldsa65 = "ml_pub",
        workerPubFingerprint = "fp_1",
        pocketId = "p_1",
        deviceId = "dev_1"
    )

    @Test
    fun `missing sealed envelope hard-blocks approval and disables Approve action`() = runTest {
        val (repo, _, _) = createTestFixture()
        val dtoWithoutEnvelope = PendingApprovalDto(
            approvalId = "appr_no_env",
            quoteId = "q_1",
            requestCode = "74-FOX-BLUE",
            state = ApprovalState.PENDING_APPROVAL,
            chain = "base-sepolia",
            chainId = 84532L,
            action = "erc20_transfer",
            sequence = 1L,
            expiresAt = 9999999999L,
            sealedEnvelope = null
        )

        val decoded = repo.decodePendingApprovalLocally(dtoWithoutEnvelope, testWorkerConfig)
        assertFalse(decoded.displayModel.canApprove)
        assertTrue(decoded.displayModel.hardBlockedReasons.isNotEmpty())
        assertTrue(decoded.displayModel.untrustedContext.collapsedByDefault)
    }

    @Test
    fun `valid sealed envelope produces 3-section clear-signing model with collapsed untrusted context and middle-char highlight`() = runTest {
        val (repo, _, bridge) = createTestFixture()
        val vaultAddr = "0xAbCd11112222333344445555666677778888Ef99"
        repo.addressBookStore.addOrUpdateContact("Ledger Stax", vaultAddr, isExternalVault = true)

        // Poisoned lookalike targeting Ledger Stax!
        val poisonedRecipient = "0xAbCd99998888777766665555444433332222Ef99"
        bridge.nextDecryptedApproval = DecryptedApprovalPayload(
            approvalId = "appr_valid",
            quoteId = "q_valid",
            requestCode = "74-FOX-BLUE",
            sequence = 1L,
            expiresAt = 9999999999L,
            chainId = 84532L,
            txKind = "eip1559",
            unsignedTxBytesHex = "0x02f865",
            proposedIntent = SupportedIntent.Erc20Transfer(
                chainId = 84532L,
                assetId = "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                recipient = poisonedRecipient,
                amountAtomic = "50000000",
                maxTotalFeeNativeAtomic = "200000000000000"
            ),
            agentId = "grok-bot",
            agentName = "Grok Bot",
            statedReason = "Paying invoice\n\u202EFAKE ALERT"
        )

        val dto = PendingApprovalDto(
            approvalId = "appr_valid",
            quoteId = "q_valid",
            requestCode = "74-FOX-BLUE",
            state = ApprovalState.PENDING_APPROVAL,
            chain = "base-sepolia",
            chainId = 84532L,
            action = "erc20_transfer",
            sequence = 1L,
            expiresAt = 9999999999L,
            sealedEnvelope = SealedApprovalEnvelopeDto(
                suite = "xwing-hpke-sha256-aes256gcm-v1",
                version = "postkey/v1",
                workerId = "wrk_test_1",
                deviceId = "dev_1",
                approvalId = "appr_valid",
                chainId = 84532L,
                sequence = 1L,
                expiresAt = 9999999999L,
                kemKeyVersion = 1L,
                envelopeSalt = "salt",
                encCt = "ct",
                ciphertext = "cipher",
                workerSignature = "sig"
            )
        )

        val decoded = repo.decodePendingApprovalLocally(dto, testWorkerConfig, nowEpochSec = 1000L)
        assertEquals("wrk_test_1", bridge.lastExpectedWorkerIdChecked)
        val dm = decoded.displayModel

        // Section 1: decoded strictly locally
        assertNotNull(dm.guaranteed)
        assertEquals("50.00", dm.guaranteed!!.outgoingAmountFormatted)
        assertEquals("USDC", dm.guaranteed!!.outgoingSymbol)

        // Section 2: Anti-poisoning alert triggered + middle 24 hex chars highlighted!
        assertNotNull(dm.estimated)
        assertTrue(dm.estimated!!.poisoningReport.isSuspicious)
        assertTrue(dm.estimated!!.warnings.contains(PolicyWarning.ADDRESS_POISONING_SIMILAR))
        assertEquals(6, dm.estimated!!.chunkedRecipient.middleHighlightedChunks.size)
        assertEquals(listOf("8888", "7777", "6666", "5555", "4444", "3333"), dm.estimated!!.chunkedRecipient.middleHighlightedChunks)

        // Section 3: Untrusted context collapsed & sanitized!
        assertTrue(dm.untrustedContext.collapsedByDefault)
        assertFalse(dm.untrustedContext.sanitizedStatedReason.contains('\u202E'))
        assertFalse(dm.untrustedContext.sanitizedStatedReason.contains('\n'))

        // Plain request code preserved
        assertEquals("74-FOX-BLUE", dm.requestCode)

        // Envelope AAD pinning: mismatched worker_id or chain_id MUST hard-block BEFORE decryption!
        val spoofedWorkerDto = dto.copy(sealedEnvelope = dto.sealedEnvelope!!.copy(workerId = "wrk_evil"))
        val blocked1 = repo.decodePendingApprovalLocally(spoofedWorkerDto, testWorkerConfig, nowEpochSec = 1000L)
        assertFalse(blocked1.displayModel.canApprove)
        assertTrue(blocked1.displayModel.hardBlockedReasons.first().contains("worker_id"))

        val spoofedChainDto = dto.copy(sealedEnvelope = dto.sealedEnvelope!!.copy(chainId = 1L))
        val blocked2 = repo.decodePendingApprovalLocally(spoofedChainDto, testWorkerConfig, nowEpochSec = 1000L)
        assertFalse(blocked2.displayModel.canApprove)
        assertTrue(blocked2.displayModel.hardBlockedReasons.first().contains("chain_id"))
    }

    @Test
    fun `controller enforces backup verification gate on Receive, TEE badge, and zero-biometric offline Panic Freeze`() = runTest {
        val (_, controller, _) = createTestFixture(strongBoxAvailable = false)
        val bio = FakeBiometricCryptoRunner()

        assertTrue(controller.provisionStandardEoa("strong-backup-passphrase".toCharArray(), bio))
        val afterProvisionPrompts = bio.totalPrompts

        // Persistent TEE warning badge must be visible, and Receive MUST stay locked until verified
        assertTrue(controller.uiState.value.showTeeFallbackBadge)
        assertFalse(controller.uiState.value.canShowReceiveAddress)

        // Verify offline Argon2id backup -> Receive unlocks AND plaintext kit is purged!
        val kit = controller.uiState.value.pendingRecoveryKitJson!!
        assertTrue(controller.verifyStandardBackup(kit, "strong-backup-passphrase".toCharArray()))
        assertTrue(controller.uiState.value.canShowReceiveAddress)
        assertEquals(null, controller.uiState.value.pendingRecoveryKitJson)

        // Engage offline Panic Freeze -> zero biometric spending prompts required!
        val freezeRes = controller.engagePanicFreeze("Suspected compromise")
        assertTrue(freezeRes.localFrozen)
        assertTrue(controller.uiState.value.isLocallyFrozen)
        assertEquals(afterProvisionPrompts, bio.totalPrompts)
    }

    @Test
    fun `approve blocks before secondary checks complete and 15s inbox poll never downgrades verified selectedApproval`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val spending = SpendingKeyManager(ks, storage, bridge)
        val device = DeviceKeyManager(ks, storage, bridge)
        val safety = LocalSafetyStore(storage)
        val book = AddressBookStore(storage)
        val log = AuthorizationLogStore(storage)
        val nonce = LocalNonceManager(storage)

        val dto = PendingApprovalDto(
            approvalId = "appr_poll_1",
            quoteId = "q_poll_1",
            requestCode = "88-FOX-RED",
            state = ApprovalState.PENDING_APPROVAL,
            chain = "base-sepolia",
            chainId = 84532L,
            action = "erc20_transfer",
            sequence = 1L,
            expiresAt = 9999999999L,
            sealedEnvelope = SealedApprovalEnvelopeDto(
                suite = "xwing-hpke-sha256-aes256gcm-v1",
                version = "postkey/v1",
                workerId = "wrk_test_1",
                deviceId = "dev_1",
                approvalId = "appr_poll_1",
                chainId = 84532L,
                sequence = 1L,
                expiresAt = 9999999999L,
                kemKeyVersion = 1L,
                envelopeSalt = "salt",
                encCt = "ct",
                ciphertext = "cipher",
                workerSignature = "sig"
            )
        )
        bridge.nextDecryptedApproval = DecryptedApprovalPayload(
            approvalId = "appr_poll_1",
            quoteId = "q_poll_1",
            requestCode = "88-FOX-RED",
            sequence = 1L,
            expiresAt = 9999999999L,
            chainId = 84532L,
            txKind = "eip1559",
            unsignedTxBytesHex = "0x02f865",
            proposedIntent = SupportedIntent.Erc20Transfer(
                chainId = 84532L,
                assetId = "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                recipient = "0x222233334444555566667777888899990000AaBb",
                amountAtomic = "50000000",
                maxTotalFeeNativeAtomic = "200000000000000"
            ),
            agentId = "claude",
            agentName = "Claude"
        )

        // Seed paired worker config in storage so refreshInboxOnce runs against our in-memory interceptor
        val jsonCodec = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        storage.writeString(
            "paired_worker_config_v1",
            jsonCodec.encodeToString(PairedWorkerConfig.serializer(), testWorkerConfig)
        )
        val inboxPayloadJson = """{"pending_approvals":[${jsonCodec.encodeToString(PendingApprovalDto.serializer(), dto)}],"pending_consents":[]}"""
        val mockHttp = OkHttpClient.Builder()
            .addInterceptor { chain ->
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(inboxPayloadJson.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

        val workerApi = WorkerApiClient(deviceKeyManager = device, httpClient = mockHttp)
        val repo = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = spending,
            deviceKeyManager = device,
            safetyStore = safety,
            addressBookStore = book,
            authLogStore = log,
            nonceManager = nonce,
            workerApi = workerApi,
            broadcastClient = DirectBroadcastClient(storage = storage),
            storage = storage
        )
        val controller = PostkeyAppController(repo, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined))
        val bio = FakeBiometricCryptoRunner()
        assertTrue(controller.provisionStandardEoa("strong-backup-passphrase".toCharArray(), bio))

        // 1. Unverified approval (secondaryChecksCompleted == false) MUST be refused by approveAndDirectBroadcast!
        val unverified = repo.decodePendingApprovalLocally(dto, testWorkerConfig, runSecondaryRpcChecks = false, nowEpochSec = 1000L)
        assertFalse(unverified.secondaryChecksCompleted)
        val earlyApproveRes = repo.approveAndDirectBroadcast(unverified, bio, nowEpochSec = 1000L)
        assertTrue(earlyApproveRes is ApprovalExecutionResult.Failed)
        assertTrue((earlyApproveRes as ApprovalExecutionResult.Failed).message.contains("verification has not completed"))

        // 2. Select an already-verified approval containing a PRICE_DEVIATION hard-block + spendUsdMicros
        val verifiedWithPriceBlock: DecodedInboxApproval = unverified.copy(
            secondaryChecksCompleted = true,
            spendUsdMicros = 50_000_000L,
            displayModel = unverified.displayModel.copy(
                hardBlockedReasons = listOf("Independent price sanity check failed: PRICE_DEVIATION")
            )
        )
        controller.openApprovalForReview(verifiedWithPriceBlock)
        assertFalse(controller.uiState.value.selectedApproval!!.displayModel.canApprove)
        assertEquals(50_000_000L, controller.uiState.value.selectedApproval!!.spendUsdMicros)

        // 3. 15s inbox poll runs with runSecondaryRpcChecks = false -> MUST NOT wipe PRICE_DEVIATION hard-block!
        controller.refreshInboxOnce(runSecondaryRpcChecks = false)
        val afterPoll = controller.uiState.value.selectedApproval!!
        assertTrue(afterPoll.secondaryChecksCompleted)
        assertFalse(afterPoll.displayModel.canApprove)
        assertEquals(50_000_000L, afterPoll.spendUsdMicros)
        assertTrue(afterPoll.displayModel.hardBlockedReasons.first().contains("PRICE_DEVIATION"))
    }

    @Test
    fun `Connect AI mints scoped MCP agent key via device-auth without touching spending keys, blocks forbidden scopes, and never logs raw token`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val spending = SpendingKeyManager(ks, storage, bridge)
        val device = DeviceKeyManager(ks, storage, bridge)
        val safety = LocalSafetyStore(storage)
        val book = AddressBookStore(storage)
        val log = AuthorizationLogStore(storage)
        val nonce = LocalNonceManager(storage)

        val jsonCodec = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        storage.writeString(
            "paired_worker_config_v1",
            jsonCodec.encodeToString(PairedWorkerConfig.serializer(), testWorkerConfig)
        )

        val secretToken = "pks_super_secret_one_time_token_12345"
        var revokedCalled = false
        val mockHttp = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val path = req.url.encodedPath
                val bodyJson = when {
                    req.method == "POST" && path == "/v1/device/tokens" -> """{
                        "token_id":"tok_grok_1",
                        "client_id":"grok-bot",
                        "token":"$secretToken",
                        "name":"Grok Bot",
                        "scopes":["portfolio:read","inspect:read","quote:create","approval:request","approval:read","approval:cancel"],
                        "expires_at":9999999999,
                        "created_at":1770000000
                    }"""
                    req.method == "GET" && path == "/v1/device/tokens" -> if (revokedCalled) {
                        """{"tokens":[]}"""
                    } else {
                        """{"tokens":[{"token_id":"tok_grok_1","token_type":"static","client_id":"grok-bot","name":"Grok Bot","scopes":["portfolio:read","approval:request"],"revoked":false,"created_at":1770000000}]}"""
                    }
                    req.method == "DELETE" && path == "/v1/device/tokens/tok_grok_1" -> {
                        revokedCalled = true
                        """{"revoked":true}"""
                    }
                    else -> """{"error":{"code":"NOT_FOUND","message":"unexpected $path"}}"""
                }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(bodyJson.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

        val workerApi = WorkerApiClient(deviceKeyManager = device, httpClient = mockHttp)
        val repo = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = spending,
            deviceKeyManager = device,
            safetyStore = safety,
            addressBookStore = book,
            authLogStore = log,
            nonceManager = nonce,
            workerApi = workerApi,
            broadcastClient = DirectBroadcastClient(storage = storage),
            storage = storage
        )
        val controller = PostkeyAppController(repo, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined))
        val bio = FakeBiometricCryptoRunner()

        // MCP URL derived cleanly from paired worker origin
        assertEquals("https://postkey.example.workers.dev/mcp", controller.uiState.value.mcpServerUrl)

        // Forbidden signing scope MUST be rejected locally before hitting Worker!
        val blockedMint = controller.mintAgentToken("Evil Bot", "evil", listOf("tx:sign"))
        assertEquals(null, blockedMint)
        assertTrue(controller.uiState.value.errorMessage.orEmpty().contains("Forbidden"))

        // Valid preset mint uses device-auth ONLY (0 biometric prompts!)
        val minted = controller.mintAgentToken("Grok Bot", "grok-bot")
        assertNotNull(minted)
        assertEquals("tok_grok_1", minted!!.tokenId)
        assertEquals(secretToken, controller.uiState.value.lastMintedToken?.token)
        assertEquals(1, controller.uiState.value.agentTokens.size)
        assertEquals(0, bio.totalPrompts)

        // Raw bearer token MUST NEVER be written into the local authorization log!
        val exportedLog = controller.exportAuthReceiptsJson()
        assertFalse(exportedLog.contains(secretToken))
        assertTrue(exportedLog.contains("AGENT_TOKEN_MINTED"))

        // Revoking clears lastMintedToken and updates agentTokens list
        controller.revokeAgentToken("tok_grok_1")
        assertTrue(revokedCalled)
        assertEquals(null, controller.uiState.value.lastMintedToken)
        assertTrue(controller.uiState.value.agentTokens.isEmpty())
    }
}
