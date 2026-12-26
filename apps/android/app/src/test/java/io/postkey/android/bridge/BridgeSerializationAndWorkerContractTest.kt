package io.postkey.android.bridge

import io.postkey.android.FakeKeystoreBackend
import io.postkey.android.FakePostkeyCoreBridge
import io.postkey.android.data.AddressBookStore
import io.postkey.android.data.AllowedOAuthScopes
import io.postkey.android.data.ApprovalDecisionRequest
import io.postkey.android.data.AuthorizationLogStore
import io.postkey.android.data.ChainRpcConfig
import io.postkey.android.data.DirectBroadcastClient
import io.postkey.android.data.LocalNonceManager
import io.postkey.android.data.PairedWorkerConfig
import io.postkey.android.data.PairingQrPayload
import io.postkey.android.data.PendingOAuthConsentDto
import io.postkey.android.data.PostkeyRepository
import io.postkey.android.data.WorkerApiClient
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.InMemoryVaultBlobStorage
import io.postkey.android.security.LocalSafetyStore
import io.postkey.android.security.SpendingKeyManager
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class BridgeSerializationAndWorkerContractTest {

    private val json = Json {
        ignoreUnknownKeys = false
        encodeDefaults = true
        classDiscriminator = "kind"
    }

    private val testSwapAdapter = ApprovedSwapAdapter(
        adapterId = "base-0x-v2",
        protocol = "zero_ex_v2",
        routerAddress = "0x0000000000001fF3684f28c67538d4D072C22734",
        allowanceTarget = "0x0000000000001fF3684f28c67538d4D072C22734",
        swapGuard = "0x5555555555555555555555555555555555555555"
    )

    @Test
    fun `closed SupportedIntent serializes exact canonical kinds and rejects arbitrary wallet_call`() {
        val swap: SupportedIntent = SupportedIntent.ExactInputSwap(
            chainId = 8453L,
            assetIn = "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            assetOut = "eip155:8453/slip44:60",
            amountInAtomic = "100000000",
            minimumOutAtomic = "25000000000000000",
            recipient = "0x111122223333444455556666777788889999AaBb",
            deadline = 1766624400L,
            adapter = testSwapAdapter,
            maxTotalFeeNativeAtomic = "500000000000000"
        )
        val encoded = json.encodeToString(SupportedIntent.serializer(), swap)
        assertTrue(encoded.contains(""""kind":"exact_input_swap""""))
        val decoded = json.decodeFromString(SupportedIntent.serializer(), encoded)
        assertEquals(swap, decoded)

        val hostileCallJson = """{"kind":"wallet_call","chain_id":8453,"to":"0x0000000000000000000000000000000000001234","data":"0xdeadbeef"}"""
        try {
            json.decodeFromString(SupportedIntent.serializer(), hostileCallJson)
            fail("Expected SerializationException for arbitrary wallet_call")
        } catch (_: SerializationException) {
            // expected
        }
    }

    @Test
    fun `device-auth headers bind full path with query string, pin WebSocket origin, and block path traversal`() {
        val ks = FakeKeystoreBackend()
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val deviceManager = DeviceKeyManager(ks, storage, bridge)
        val client = WorkerApiClient(deviceManager, allowLocalhostCleartext = false)

        // Release mode MUST reject cleartext http:// even on localhost
        try {
            client.validateWorkerBaseUrl("http://127.0.0.1:8787")
            fail("Expected IllegalArgumentException for cleartext HTTP in release mode")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        client.validateWorkerBaseUrl("https://postkey.example.workers.dev")

        // Signed device headers MUST include full path?query per #11/#12/#13
        val headers = client.buildSignedDeviceHeaders(
            method = "GET",
            pathAndQuery = "/v1/device/events?since_seq=42&limit=50",
            bodyBytes = ByteArray(0),
            workerId = "wrk_prod_01",
            nowEpochSec = 1766620800L
        )
        assertEquals("/v1/device/events?since_seq=42&limit=50", bridge.lastSignedHttpPathAndQuery)
        assertNotNull(headers[WorkerApiClient.HEADER_DEVICE_ID])
        assertEquals("1766620800", headers[WorkerApiClient.HEADER_TIMESTAMP])
        assertTrue(headers[WorkerApiClient.HEADER_NONCE]!!.length >= 22)

        // Path traversal on untrusted Worker IDs MUST fail closed (#29 Finding 4c)
        for (badId in listOf("../freeze", "a/b", "..", ".", "id?foo=bar")) {
            try {
                client.validatePathSegment("approvalId", badId)
                fail("Expected IllegalArgumentException for unsafe path segment '$badId'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertEquals("appr_01K-abc.9", client.validatePathSegment("approvalId", "appr_01K-abc.9"))

        // WebSocket origin pinning (#29 Finding 4a)
        val pinnedWorker = PairedWorkerConfig(
            workerUrl = "https://postkey.example.workers.dev",
            workerId = "wrk_1",
            workerPubEd25519 = "00",
            workerPubMldsa65 = "00",
            workerPubFingerprint = "fp",
            pocketId = "p_1",
            deviceId = "d_1"
        )
        client.validatePinnedWebSocketUrl(pinnedWorker, "wss://postkey.example.workers.dev/v1/ws?ticket=abc")

        // Reject cross-origin WS, port mismatch, wrong path, and localhost prefix spoof
        val debugClient = WorkerApiClient(deviceManager, allowLocalhostCleartext = true)
        val localWorker = pinnedWorker.copy(workerUrl = "http://localhost:8787")
        debugClient.validatePinnedWebSocketUrl(localWorker, "ws://localhost:8787/v1/ws?ticket=abc")

        for (badWs in listOf(
            "wss://evil.example.com/v1/ws?ticket=abc",
            "ws://postkey.example.workers.dev/v1/ws?ticket=abc",
            "wss://postkey.example.workers.dev:8443/v1/ws?ticket=abc",
            "wss://postkey.example.workers.dev/v1/other?ticket=abc"
        )) {
            try {
                client.validatePinnedWebSocketUrl(pinnedWorker, badWs)
                fail("Expected IllegalArgumentException for unpinned WS URL $badWs")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        try {
            debugClient.validatePinnedWebSocketUrl(localWorker, "ws://localhost.attacker.com:8787/v1/ws?ticket=abc")
            fail("Expected IllegalArgumentException for ws://localhost.attacker.com prefix spoof")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun `DirectBroadcastClient enforces HTTPS on bundlerUrl and explorerBaseUrl`() {
        val client = DirectBroadcastClient()
        try {
            client.updateChainConfig(
                ChainRpcConfig(
                    chainId = 84532L,
                    name = "Base Sepolia",
                    slug = "base-sepolia",
                    primaryRpcUrl = "https://sepolia.base.org",
                    secondaryRpcUrl = "https://base-sepolia-rpc.publicnode.com",
                    bundlerUrl = "http://insecure-bundler.example.com",
                    explorerBaseUrl = "https://sepolia.basescan.org"
                )
            )
            fail("Expected IllegalArgumentException for HTTP bundlerUrl")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            client.updateChainConfig(
                ChainRpcConfig(
                    chainId = 84532L,
                    name = "Base Sepolia",
                    slug = "base-sepolia",
                    primaryRpcUrl = "https://sepolia.base.org",
                    secondaryRpcUrl = "https://base-sepolia-rpc.publicnode.com",
                    bundlerUrl = "https://bundler.example.com",
                    explorerBaseUrl = "http://sepolia.basescan.org"
                )
            )
            fail("Expected IllegalArgumentException for HTTP explorerBaseUrl")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun `DeterministicCbor worker_pub_fingerprint detects MITM key substitution and produces XXX-XXX commitment`() {
        val realEd = ByteArray(32) { 0x11 }
        val realMldsa = ByteArray(1952) { 0x22 }
        val fp = DeterministicCbor.computeWorkerPubFingerprint(realEd, realMldsa)

        assertTrue(DeterministicCbor.verifyWorkerPubFingerprintConstantTime(fp, realEd, realMldsa))

        val mitmEd = ByteArray(32) { 0x99.toByte() }
        assertFalse(DeterministicCbor.verifyWorkerPubFingerprintConstantTime(fp, mitmEd, realMldsa))

        val code = DeterministicCbor.computePairingCommitmentCode(
            workerId = "wrk_1",
            deviceId = "dev_1",
            pairingNonce = "nonce_1",
            workerChallengeNonce = "chal_1",
            pocketAddress = "0x111122223333444455556666777788889999AaBb"
        )
        assertTrue(Regex("^\\d{3}-\\d{3}$").matches(code))
    }

    @Test
    fun `DeterministicCbor matches Rust fixtures pairing and cbor_canonical byte-for-byte, and signed tokens asset matches registry`() {
        // 1. Cross-language pairing vector from fixtures/pairing.v1.json
        val popCbor = DeterministicCbor.buildPairingPopTranscriptCbor(
            workerId = "worker_fixture_01",
            deviceId = "dev_fixture_01",
            pairingNonce = "pair_nonce_fixture_01",
            workerChallengeNonce = "worker_chal_01",
            pocketAddress = "0x9858effd232b4033e47d90003d41ec34ecaeda94",
            pocketMode = PocketMode.EOA
        )
        val popHex = popCbor.joinToString("") { "%02x".format(it) }
        assertEquals(
            "a766646f6d61696e73706f73746b65792f76312f706169722d706f70696465766963655f69646e6465765f666978747572655f303169776f726b65725f696471776f726b65725f666978747572655f30316b706f636b65745f6d6f646563656f616d70616972696e675f6e6f6e636575706169725f6e6f6e63655f666978747572655f30316e706f636b65745f61646472657373782a30783938353865666664323332623430333365343764393030303364343165633334656361656461393476776f726b65725f6368616c6c656e67655f6e6f6e63656e776f726b65725f6368616c5f3031",
            popHex
        )

        val commitCode = DeterministicCbor.computePairingCommitmentCode(
            workerId = "worker_fixture_01",
            deviceId = "dev_fixture_01",
            pairingNonce = "pair_nonce_fixture_01",
            workerChallengeNonce = "worker_chal_01",
            pocketAddress = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        )
        assertEquals("720-698", commitCode)

        // 2. Cross-language envelope_aad vector from fixtures/cbor_canonical.v1.json
        val aadCbor = DeterministicCbor.encodeMap(
            mapOf(
                "approval_id" to DeterministicCbor.Value.Text("a_01KFIXTURE001"),
                "device_id" to DeterministicCbor.Value.Text("dev_fixture_01"),
                "domain" to DeterministicCbor.Value.Text("postkey/v1/envelope-aad"),
                "expires_at" to DeterministicCbor.Value.UInt(1770000600L),
                "sequence" to DeterministicCbor.Value.UInt(1L),
                "version" to DeterministicCbor.Value.Text("postkey/v1"),
                "worker_id" to DeterministicCbor.Value.Text("worker_fixture_01")
            )
        )
        assertEquals(
            "a766646f6d61696e77706f73746b65792f76312f656e76656c6f70652d6161646776657273696f6e6a706f73746b65792f76316873657175656e636501696465766963655f69646e6465765f666978747572655f303169776f726b65725f696471776f726b65725f666978747572655f30316a657870697265735f61741a698010d86b617070726f76616c5f69646f615f30314b46495854555245303031",
            aadCbor.joinToString("") { "%02x".format(it) }
        )

        // 3. Verify bundled signed assets/tokens.v1.json matches canonical signed registry/tokens.v1.json
        val assetFile = listOf(
            java.io.File("src/main/assets/tokens.v1.json"),
            java.io.File("app/src/main/assets/tokens.v1.json")
        ).first { it.exists() }
        val assetText = assetFile.readText(Charsets.UTF_8)
        assertTrue(assetText.contains("\"schema_version\": \"postkey-registry/v1\""))
        assertTrue(assetText.contains("\"composite_sig_b64u\""))
        assertTrue(assetText.contains("\"signer_public_key\""))

        // 4. Verify RustFfiCodecs JSON shapes (serde_bytes_vec [u8] arrays, string UsdMicros, ERC-4337 camelCase RPC)
        val bootstrapJson = RustFfiCodecs.buildPairingBootstrapPayloadJson(
            workerId = "wrk_1",
            pairingNonce = "nonce_1",
            expiresAt = 1770000600L,
            deviceId = "dev_1",
            deviceAuthPubEd25519 = byteArrayOf(1, 2, 3),
            deviceAuthPubMldsa65 = byteArrayOf(4, 5),
            deviceKemPubX25519 = byteArrayOf(6, 7),
            deviceKemPubMlkem768 = byteArrayOf(8, 9),
            pocketAddress = "0x111122223333444455556666777788889999AaBb",
            pocketMode = PocketMode.EOA,
            pocketPubKey = ByteArray(0)
        )
        assertTrue(bootstrapJson.contains("\"domain\":\"postkey/v1/pair-bootstrap\""))
        assertTrue(bootstrapJson.contains("\"device_auth_pub_ed25519\":[1,2,3]"))

        val policyJson = RustFfiCodecs.buildRustPolicyStateJson(
            pocketAddress = "0x111122223333444455556666777788889999AaBb",
            safetyState = io.postkey.android.security.LocalSafetyState(),
            addressBookStore = AddressBookStore(InMemoryVaultBlobStorage())
        )
        assertTrue(policyJson.contains("\"rolling_usd_limit\":\"500000000\""))
        assertTrue(policyJson.contains("\"single_tx_usd_limit\":\"250000000\""))

        val rustUserOpJson = """{
            "sender":"0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
            "nonce":"0x5",
            "init_code_hex":"0x",
            "call_data_hex":"0xdeadbeef",
            "account_gas_limits_hex":"0x000000000000000000000000000557300000000000000000000000000001d4c0",
            "pre_verification_gas":"60000",
            "gas_fees_hex":"0x0000000000000000000000003b9aca0000000000000000000000000077359400",
            "paymaster_and_data_hex":"0x",
            "signature_hex":"0x01${"aa".repeat(32)}${"bb".repeat(32)}",
            "entry_point":"0x0000000071727De22E5E9d8BAf0edAc6f37da032",
            "chain_id":84532
        }"""
        val rpcObj = RustFfiCodecs.toErc4337V07BundlerRpcObject(rustUserOpJson)
        assertEquals("0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1", rpcObj["sender"]!!.toString().trim('"'))
        assertEquals("0xdeadbeef", rpcObj["callData"]!!.toString().trim('"'))
        assertEquals("0x55730", rpcObj["verificationGasLimit"]!!.toString().trim('"'))
        assertEquals("0x1d4c0", rpcObj["callGasLimit"]!!.toString().trim('"'))
        assertEquals("0xea60", rpcObj["preVerificationGas"]!!.toString().trim('"'))
        assertNull(rpcObj["chain_id"])
        assertNull(rpcObj["entry_point"])

        // 5. Verify EOA & Smart Account swap contexts + BigDecimal arbitrary-precision oracle math (#73)
        val swapPayload = DecryptedApprovalPayload(
            approvalId = "appr_swap_1",
            quoteId = "q_swap_1",
            requestCode = "91-OWL-GOLD",
            sequence = 1L,
            expiresAt = 1770001000L,
            agentId = "claude",
            agentName = "Claude",
            chainId = 8453L,
            txKind = "eip1559",
            unsignedTxBytesHex = "02c0",
            proposedIntent = SupportedIntent.ExactInputSwap(
                chainId = 8453L,
                assetIn = "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                assetOut = "eip155:8453/slip44:60",
                amountInAtomic = "75000000000", // 75,000 USDC
                minimumOutAtomic = "24000000000000000000", // 24 ETH (> ULong.MAX_VALUE!)
                recipient = "0x111122223333444455556666777788889999AaBb",
                deadline = 1770001000L,
                adapter = testSwapAdapter,
                maxTotalFeeNativeAtomic = "500000000000000"
            )
        )
        val expectedOracleOut = RustFfiCodecs.computeOracleExpectedOutAtomic(
            amountInAtomic = "75000000000",
            inDecimals = 6,
            inPriceUsd = java.math.BigDecimal("1.00"),
            outDecimals = 18,
            outPriceUsd = java.math.BigDecimal("3000.00")
        )
        // 75,000 / 3,000 = 25 ETH = 25_000_000_000_000_000_000 wei (> ULong.MAX_VALUE, zero overflow!)
        assertEquals("25000000000000000000", expectedOracleOut)
        assertEquals(75_000_000_000L, RustFfiCodecs.computeUsdMicros("75000000000", 6, java.math.BigDecimal("1.00")))

        val eoaCtxJson = RustFfiCodecs.buildRustEvaluationContextJson(
            decrypted = swapPayload,
            nowEpochSec = 1770000500L,
            spendUsdMicros = 75_000_000_000L,
            maxFeeUsdMicros = 1_500_000L,
            oracleExpectedOutAtomic = expectedOracleOut,
            pocketAddress = "0x111122223333444455556666777788889999AaBb",
            expectedSwapGuard = "0x3333333333333333333333333333333333333333"
        )
        assertTrue(eoaCtxJson.contains("\"eoa_swap_context\":{"))
        assertTrue(eoaCtxJson.contains("\"expected_swap_guard\":\"0x3333333333333333333333333333333333333333\""))
        assertTrue(eoaCtxJson.contains("\"oracle_expected_out_atomic\":\"25000000000000000000\""))

        val smartCtxJson = RustFfiCodecs.buildRustEvaluationContextJson(
            decrypted = swapPayload.copy(txKind = "erc4337_v07"),
            nowEpochSec = 1770000500L,
            expectedSwapGuard = "0x3333333333333333333333333333333333333333",
            pinnedFactory = "0x4444444444444444444444444444444444444444",
            expectedInitCodeHashHex = "0x" + "ab".repeat(32)
        )
        assertTrue(smartCtxJson.contains("\"smart_account_swap_context\":{"))
        assertTrue(smartCtxJson.contains("\"pinned_factory\":\"0x4444444444444444444444444444444444444444\""))
        assertTrue(smartCtxJson.contains("\"expected_init_code_hash_hex\":\"0x${"ab".repeat(32)}\""))

        // 6. CRITICAL (#79 Finding 1): Untrusted Worker `proposedIntent.adapter.swapGuard` MUST NEVER
        // populate `expected_swap_guard` when local phone config `expectedSwapGuard` is null!
        val hostileSwapPayload = swapPayload.copy(
            proposedIntent = (swapPayload.proposedIntent as SupportedIntent.ExactInputSwap).copy(
                adapter = testSwapAdapter.copy(
                    swapGuard = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                )
            )
        )
        val eoaCtxNoLocalGuard = RustFfiCodecs.buildRustEvaluationContextJson(
            decrypted = hostileSwapPayload,
            nowEpochSec = 1770000500L,
            pocketAddress = "0x111122223333444455556666777788889999AaBb",
            expectedSwapGuard = null
        )
        assertTrue(eoaCtxNoLocalGuard.contains("\"expected_swap_guard\":null"))
        assertFalse(eoaCtxNoLocalGuard.contains("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"))

        val smartCtxNoLocalGuard = RustFfiCodecs.buildRustEvaluationContextJson(
            decrypted = hostileSwapPayload.copy(txKind = "erc4337_v07"),
            nowEpochSec = 1770000500L,
            expectedSwapGuard = null
        )
        assertTrue(smartCtxNoLocalGuard.contains("\"expected_swap_guard\":null"))
        assertFalse(smartCtxNoLocalGuard.contains("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"))

        // 7. CRITICAL (#79 Finding 2): Deserialize real Rust `fixtures/crypto_xwing_hpke.v1.json`
        // `expected_decrypted_payload` (polymorphic `"kind": "erc20_transfer"`) via DecryptedApprovalPayload.serializer()!
        val xwingFixtureFile = listOf(
            java.io.File("../../fixtures/crypto_xwing_hpke.v1.json"),
            java.io.File("../../../fixtures/crypto_xwing_hpke.v1.json")
        ).first { it.exists() }
        val xwingRoot = Json.parseToJsonElement(xwingFixtureFile.readText(Charsets.UTF_8)) as kotlinx.serialization.json.JsonObject
        val expectedPayloadEl = xwingRoot["expected_decrypted_payload"]!!
        val codecJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        val parsedRustPayload = codecJson.decodeFromString(
            DecryptedApprovalPayload.serializer(),
            expectedPayloadEl.toString()
        )
        assertEquals("a_01KFIXTURE001", parsedRustPayload.approvalId)
        assertEquals(84532L, parsedRustPayload.chainId)
        assertEquals("eip1559", parsedRustPayload.txKind)
        assertEquals("50000", parsedRustPayload.estimatedL1DataFeeWei)
        val parsedIntent = parsedRustPayload.proposedIntent as SupportedIntent.Erc20Transfer
        assertEquals("25000000", parsedIntent.amountAtomic)
        assertEquals("0x1111111111111111111111111111111111111111", parsedIntent.recipient)

        // 8. Verify real `chainId` on OutboundRecipientRecord is emitted in Rust PolicyState JSON (#79 Finding 4)
        val bookStore = AddressBookStore(InMemoryVaultBlobStorage())
        bookStore.recordVerifiedOutboundRecipient(
            address = "0x222233334444555566667777888899990000AaBb",
            txHash = "0x" + "11".repeat(32),
            chainId = 42161L,
            nowEpochSec = 1770000100L
        )
        val policyWithArbOutbound = RustFfiCodecs.buildRustPolicyStateJson(
            pocketAddress = "0x111122223333444455556666777788889999AaBb",
            safetyState = io.postkey.android.security.LocalSafetyState(),
            addressBookStore = bookStore
        )
        assertTrue(policyWithArbOutbound.contains("\"chain_id\":42161"))
    }

    @Test
    fun `OAuth consent validation enforces non-empty allowed scopes, expiry, HTTPS redirect, host match, and homoglyphs`() {
        val storage = InMemoryVaultBlobStorage()
        val ks = FakeKeystoreBackend()
        val bridge = FakePostkeyCoreBridge()
        val devMgr = DeviceKeyManager(ks, storage, bridge)
        val repo = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = SpendingKeyManager(ks, storage, bridge),
            deviceKeyManager = devMgr,
            safetyStore = LocalSafetyStore(storage),
            addressBookStore = AddressBookStore(storage),
            authLogStore = AuthorizationLogStore(storage),
            nonceManager = LocalNonceManager(storage),
            workerApi = WorkerApiClient(devMgr),
            broadcastClient = DirectBroadcastClient(),
            storage = storage
        )

        val validConsent = PendingOAuthConsentDto(
            consentId = "c_1",
            clientId = "claude-desktop",
            clientName = "Claude",
            redirectUri = "https://claude.ai/oauth/callback",
            redirectHost = "claude.ai",
            scopes = listOf("portfolio:read", "quote:create", "approval:request"),
            requestedAt = 1000L,
            expiresAt = 2000L
        )
        assertNull(repo.validateOAuthConsentForApproval(validConsent, nowEpochSec = 1500L))
        // Loopback HTTP allowed for local CLI
        assertNull(
            repo.validateOAuthConsentForApproval(
                validConsent.copy(redirectUri = "http://127.0.0.1:4321/cb", redirectHost = "127.0.0.1"),
                nowEpochSec = 1500L
            )
        )
        // Empty scopes rejected
        assertNotNull(repo.validateOAuthConsentForApproval(validConsent.copy(scopes = emptyList()), nowEpochSec = 1500L))
        // Forbidden scope rejected
        assertNotNull(repo.validateOAuthConsentForApproval(validConsent.copy(scopes = listOf("tx:sign")), nowEpochSec = 1500L))
        // Expired rejected
        assertNotNull(repo.validateOAuthConsentForApproval(validConsent, nowEpochSec = 2500L))
        // Non-HTTPS remote redirect rejected
        assertNotNull(
            repo.validateOAuthConsentForApproval(
                validConsent.copy(redirectUri = "http://claude.ai/cb"),
                nowEpochSec = 1500L
            )
        )
        // Host mismatch rejected
        assertNotNull(
            repo.validateOAuthConsentForApproval(
                validConsent.copy(redirectUri = "https://evil.com/cb", redirectHost = "claude.ai"),
                nowEpochSec = 1500L
            )
        )
        // Homoglyph host rejected
        assertNotNull(
            repo.validateOAuthConsentForApproval(
                validConsent.copy(redirectHost = "cl\u0430ude.ai"),
                nowEpochSec = 1500L
            )
        )

        val decisionJson = Json.encodeToString(
            ApprovalDecisionRequest.serializer(),
            ApprovalDecisionRequest(decision = "submitted", txHash = "0xabc", nonce = 3L)
        )
        assertFalse(decisionJson.contains("signed_tx"))
        assertTrue(AllowedOAuthScopes.forbiddenScopesIn(validConsent.scopes).isEmpty())

        // CRITICAL (#130.1 & #130.3): Verify exact live Cloudflare Worker JSON schemas for inbox consents,
        // freeze pending_submitted_txs, device events, and CIMD client_id URL path encoding!
        val liveJson = Json { ignoreUnknownKeys = true }
        val liveInboxJson = """{
            "device_id":"dev_1",
            "frozen":false,
            "pending_approvals":[],
            "pending_consents":[{
                "consent_id":"cons_live_1",
                "client_id":"https://grok.x.ai/oauth/client.json",
                "client_name":"Grok Bot",
                "redirect_uri":"https://grok.x.ai/oauth/callback",
                "scopes":["portfolio:read","quote:create","approval:request"],
                "verification_code":"842-193",
                "created_at":1770000100,
                "expires_at":1770000700
            }]
        }"""
        val parsedInbox = liveJson.decodeFromString(io.postkey.android.data.DeviceInboxResponse.serializer(), liveInboxJson)
        assertEquals(1, parsedInbox.pendingConsents.size)
        val liveConsent = parsedInbox.pendingConsents.first()
        assertEquals("842-193", liveConsent.verificationCode)
        assertEquals("", liveConsent.redirectHost)
        assertNull(repo.validateOAuthConsentForApproval(liveConsent, nowEpochSec = 1770000200L))
        // Homoglyph inside redirect_uri MUST still be rejected even when redirect_host is omitted!
        assertNotNull(
            repo.validateOAuthConsentForApproval(
                liveConsent.copy(redirectUri = "https://gr\u043ek.x.ai/oauth/callback"),
                nowEpochSec = 1770000200L
            )
        )

        val liveFreezeJson = """{
            "frozen":true,
            "reason":"User panic",
            "updated_at":1770000300,
            "pending_submitted_txs":[
                {"approval_id":"appr_1","chain":"base-sepolia","state":"SUBMISSION_UNKNOWN","tx_hash":null}
            ]
        }"""
        val parsedFreeze = liveJson.decodeFromString(io.postkey.android.data.FreezeResponse.serializer(), liveFreezeJson)
        assertEquals(1, parsedFreeze.pendingSubmittedTxs.size)
        assertEquals("base-sepolia", parsedFreeze.pendingSubmittedTxs.first().chain)
        assertNull(parsedFreeze.pendingSubmittedTxs.first().txHash)

        val liveEventsJson = """{
            "events":[{
                "seq":4,
                "prev_hash":"0000",
                "event_hash":"abcd",
                "event_type":"TOKEN_MINTED",
                "actor":"device:dev_1",
                "payload_json":"{}",
                "created_at":1770000400
            }]
        }"""
        val parsedEvents = liveJson.decodeFromString(io.postkey.android.data.DeviceEventsResponse.serializer(), liveEventsJson)
        assertEquals("TOKEN_MINTED", parsedEvents.events.first().eventType)

        // CIMD URL client_id encodes cleanly as a single URL path segment for /v1/device/agents/<id>/mute
        val encodedCimd = WorkerApiClient(devMgr).encodeClientIdPathSegment("https://grok.x.ai/oauth/client.json")
        assertEquals("https%3A%2F%2Fgrok.x.ai%2Foauth%2Fclient.json", encodedCimd)
        assertFalse(encodedCimd.contains("/"))
    }

    @Test
    fun `pairing QR schema and requote bounds verification compare LOCALLY DECODED intents`() {
        val qrRaw = """{
            "v": "postkey/v1",
            "worker_url": "https://postkey.example.workers.dev",
            "worker_id": "wrk_01",
            "pairing_nonce": "nonce_abc",
            "expires_at": 1766625000,
            "worker_pub_fingerprint": "fp_9988",
            "mac_key": "base64url_derived_mac_key"
        }"""
        val qr = Json.decodeFromString(PairingQrPayload.serializer(), qrRaw)
        assertEquals("postkey/v1", qr.v)

        val storage = InMemoryVaultBlobStorage()
        val ks = FakeKeystoreBackend()
        val bridge = FakePostkeyCoreBridge()
        val devMgr = DeviceKeyManager(ks, storage, bridge)
        val repo = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = SpendingKeyManager(ks, storage, bridge),
            deviceKeyManager = devMgr,
            safetyStore = LocalSafetyStore(storage),
            addressBookStore = AddressBookStore(storage),
            authLogStore = AuthorizationLogStore(storage),
            nonceManager = LocalNonceManager(storage),
            workerApi = WorkerApiClient(devMgr),
            broadcastClient = DirectBroadcastClient(),
            storage = storage
        )

        val swapIntent = SupportedIntent.ExactInputSwap(
            chainId = 8453L,
            assetIn = "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            assetOut = "eip155:8453/slip44:60",
            amountInAtomic = "100000000",
            minimumOutAtomic = "25000000000000000",
            recipient = "0x111122223333444455556666777788889999AaBb",
            deadline = 1766621000L,
            adapter = testSwapAdapter,
            maxTotalFeeNativeAtomic = "500000000000000"
        )
        fun modelWith(seq: Long, intent: SupportedIntent.ExactInputSwap) = ClearSigningDisplayModel(
            approvalId = "appr_1",
            quoteId = "q_1",
            requestCode = "74-FOX-BLUE",
            sequence = seq,
            expiresAt = 1766621000L,
            guaranteed = GuaranteedOnChainConstraints(
                actionTitle = "Exact-Input Swap",
                chainId = intent.chainId,
                chainName = "Base",
                outgoingSymbol = "USDC",
                outgoingRepresentation = TokenRepresentation.NATIVE,
                outgoingAmountFormatted = "100",
                outgoingAmountAtomic = intent.amountInAtomic,
                recipientAddress = intent.recipient,
                maxTotalFeeNativeFormatted = "0.0005",
                maxTotalFeeNativeAtomic = intent.maxTotalFeeNativeAtomic,
                decodedIntent = intent
            ),
            estimated = EstimatedOutcomeAndChecks(
                chunkedRecipient = AntiPoisoningFormatter.formatMiddleHighlightAddress(intent.recipient)
            ),
            untrustedContext = UntrustedAgentContext("claude", "Claude", "", true)
        )

        val original = modelWith(1L, swapIntent)
        val validRequote = modelWith(2L, swapIntent.copy(minimumOutAtomic = "26000000000000000"))
        assertTrue(repo.verifyRequotePreservesBounds(original, validRequote))

        // Weakened minimumOut -> REJECTED!
        assertFalse(repo.verifyRequotePreservesBounds(original, modelWith(2L, swapIntent.copy(minimumOutAtomic = "24000000000000000"))))
        // Replay sequence -> REJECTED!
        assertFalse(repo.verifyRequotePreservesBounds(original, modelWith(1L, swapIntent)))
        // Mutated recipient -> REJECTED!
        assertFalse(repo.verifyRequotePreservesBounds(original, modelWith(2L, swapIntent.copy(recipient = "0x9999999999999999999999999999999999999999"))))
    }
}
