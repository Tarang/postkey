import XCTest
import CoreImage
import UIKit
@testable import Postkey

final class ClearSigningViewModelTests: XCTestCase {
    func testConnectionScreenshotReadsSingleCodeOnly() throws {
        let filter = try XCTUnwrap(CIFilter(name: "CIQRCodeGenerator"))
        let text = #"{"v":"postkey/link/v1","pairing_nonce":"lnk_0123456789abcdef0123456789abcdef"}"#
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        let qr = try XCTUnwrap(filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 9, y: 9)))
        let canvas = CGRect(x: 0, y: 0, width: 1100, height: 640)
        let white = CIImage(color: .white).cropped(to: canvas)
        let left = qr.transformed(by: CGAffineTransform(translationX: 70, y: 80)).composited(over: white)
        let both = qr.transformed(by: CGAffineTransform(translationX: 620, y: 80)).composited(over: left)
        let context = CIContext(options: [.useSoftwareRenderer: true])
        func png(_ image: CIImage) throws -> Data {
            let bitmap = try XCTUnwrap(context.createCGImage(image, from: canvas))
            return try XCTUnwrap(UIImage(cgImage: bitmap).pngData())
        }
        XCTAssertEqual(ConnectionScreenshot.read(try png(left)), text)
        XCTAssertNil(ConnectionScreenshot.read(try png(both)))
        XCTAssertNil(ConnectionScreenshot.read(try png(white)))
    }

    // MARK: - Helper to Build Strict Unsigned EIP-1559 RLP Bytes

    private func encodeRLPBytes(_ data: Data) -> Data {
        if data.count == 1 && data[0] < 0x80 { return data }
        if data.count <= 55 {
            return Data([0x80 + UInt8(data.count)]) + data
        }
        let lenBytes = minimalBigEndian(UInt64(data.count))
        return Data([0xb7 + UInt8(lenBytes.count)]) + lenBytes + data
    }

    private func encodeRLPUInt(_ value: UInt64) -> Data {
        if value == 0 { return Data([0x80]) }
        return encodeRLPBytes(minimalBigEndian(value))
    }

    private func minimalBigEndian(_ value: UInt64) -> Data {
        var v = value
        var bytes: [UInt8] = []
        while v > 0 {
            bytes.append(UInt8(v & 0xFF))
            v >>= 8
        }
        return Data(bytes.reversed())
    }

    private func encodeRLPList(_ encodedItems: [Data]) -> Data {
        let body = encodedItems.reduce(Data(), +)
        if body.count <= 55 {
            return Data([0xc0 + UInt8(body.count)]) + body
        }
        let lenBytes = minimalBigEndian(UInt64(body.count))
        return Data([0xf7 + UInt8(lenBytes.count)]) + lenBytes + body
    }

    private func makeUnsignedEip1559Tx(
        chainId: UInt64 = 84532,
        nonce: UInt64 = 3,
        maxPriorityFee: UInt64 = 1_000_000,
        maxFeePerGas: UInt64 = 2_000_000_000,
        gasLimit: UInt64 = 65_000,
        toHex: String,
        valueWei: UInt64,
        data: Data = Data()
    ) -> Data {
        let toBytes = WireEncoding.hexToData(toHex) ?? Data()
        let items: [Data] = [
            encodeRLPUInt(chainId),
            encodeRLPUInt(nonce),
            encodeRLPUInt(maxPriorityFee),
            encodeRLPUInt(maxFeePerGas),
            encodeRLPUInt(gasLimit),
            encodeRLPBytes(toBytes),
            encodeRLPUInt(valueWei),
            encodeRLPBytes(data),
            Data([0xc0]) // empty accessList
        ]
        return Data([0x02]) + encodeRLPList(items)
    }

    private func makeErc20TransferCalldata(recipientHex: String, amount: UInt64) -> Data {
        var calldata = Data([0xa9, 0x05, 0x9c, 0xbb])
        calldata.append(Data(repeating: 0, count: 12))
        calldata.append(WireEncoding.hexToData(recipientHex)!)
        var amountWord = Data(repeating: 0, count: 24)
        var be = amount.bigEndian
        withUnsafeBytes(of: &be) { amountWord.append(contentsOf: $0) }
        calldata.append(amountWord)
        return calldata
    }

    // MARK: - Strict Local Decode & Clear-Signing Tests

    func testLocalDecodeOfPinnedCanonicalUSDCTransfer() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let baseSepoliaUsdc = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
        let recipient = "0x111122223333444455556666777788889999AaAA"
        let calldata = makeErc20TransferCalldata(recipientHex: recipient, amount: 50_000_000) // 50 USDC (6 decimals)
        let rawTx = makeUnsignedEip1559Tx(chainId: 84532, nonce: 7, toHex: baseSepoliaUsdc, valueWei: 0, data: calldata)

        let model = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: rawTx,
            format: .eip1559UnsignedRlp,
            chainId: 84532,
            approvalId: "a_01",
            quoteId: "q_01",
            requestCode: "74-FOX-BLUE",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "10000000000000",
            agentId: "claude-mcp",
            agentName: "Claude\u{202E}SPOOF",
            statedReason: "Pay\n\ninvoice\u{200B} #42",
            pocketAddress: "0x9999888877776666555544443333222211110000",
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            isLocallyFrozen: false
        )

        // Section 1 derived strictly from decoded bytes
        XCTAssertEqual(model.guaranteed.spendAmountDisplay, "50 USDC")
        XCTAssertEqual(model.guaranteed.spendAssetLabel, "USDC (Native · Circle Testnet)")
        XCTAssertEqual(model.guaranteed.recipientTrust, .newRecipient)
        XCTAssertEqual(model.guaranteed.nonce, 7)
        XCTAssertTrue(model.estimated.warnings.contains(.newRecipient))

        // Section 3 untrusted context sanitized (bidi override & zero-width stripped!)
        XCTAssertFalse(model.untrustedContext.sanitizedAgentName.contains("\u{202E}"))
        XCTAssertFalse((model.untrustedContext.sanitizedStatedReason ?? "").contains("\u{200B}"))
        XCTAssertEqual(model.requestCode, "74-FOX-BLUE")
    }

    func testDefaultDenyDecoderRejectsDangerousAndUnknownTransactions() {
        let bridge = DefaultPostkeyCoreBridge()
        let baseSepoliaUsdc = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
        let unknownToken = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"

        let cases: [(name: String, raw: Data)] = [
            ("EIP-7702 authorization", Data([0x04, 0xc0])),
            ("Unknown selector 0xdeadbeef", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0xde, 0xad, 0xbe, 0xef, 0x00]))),
            ("setApprovalForAll", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0xa2, 0x2c, 0xb4, 0x65, 0x00]))),
            ("installModule", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0x95, 0x17, 0xe2, 0x9f, 0x00]))),
            ("upgradeTo", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0x36, 0x59, 0xcf, 0xe6, 0x00]))),
            ("delegatecall", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0x5c, 0x60, 0xda, 0x1b, 0x00]))),
            ("Standalone ERC-20 approve", makeUnsignedEip1559Tx(toHex: baseSepoliaUsdc, valueWei: 0, data: Data([0x09, 0x5e, 0xa7, 0xb3, 0x00]))),
            ("Unpinned unknown token", makeUnsignedEip1559Tx(toHex: unknownToken, valueWei: 0, data: makeErc20TransferCalldata(recipientHex: "0x111122223333444455556666777788889999AaAA", amount: 100))),
            ("Contract creation (empty to)", makeUnsignedEip1559Tx(toHex: "", valueWei: 0, data: Data([0x60, 0x80]))),
            ("Chain ID mismatch", makeUnsignedEip1559Tx(chainId: 1, toHex: "0x111122223333444455556666777788889999AaAA", valueWei: 1000))
        ]

        for testCase in cases {
            XCTAssertThrowsError(
                try bridge.decodeAndEvaluateTransaction(
                    payloadBytes: testCase.raw,
                    format: .eip1559UnsignedRlp,
                    chainId: 84532,
                    approvalId: "a_bad",
                    quoteId: "q_bad",
                    requestCode: "11-BAD-REQ",
                    sequence: 1,
                    expiresAt: Date().addingTimeInterval(60),
                    estimatedL1DataFeeWei: "0",
                    agentId: "bot",
                    agentName: "Bot",
                    statedReason: nil,
                    pocketAddress: "0x9999888877776666555544443333222211110000",
                    addressBook: [],
                    externalVaultAddress: nil,
                    outboundHistory: [],
                    spendLimits: .default,
                    spendHistory: [],
                    isLocallyFrozen: false
                ),
                "Expected default-deny rejection for: \(testCase.name)"
            )
        }
    }

    func testCumulativeRolling24hCapBlocksSmurfingAndUntrustedContextDefaultsCollapsed() async throws {
        let bridge = DefaultPostkeyCoreBridge()
        let rawTx = makeUnsignedEip1559Tx(
            chainId: 84532,
            toHex: "0x111122223333444455556666777788889999AaAA",
            valueWei: 300_000_000_000_000_000 // 0.3 ETH
        )

        // Prior spend 0.3 ETH within 24h + new 0.3 ETH > 0.5 ETH rolling cap -> HARD BLOCK!
        let priorSpend = [
            SpendHistoryEntry(
                approvalId: "a_prev",
                assetId: "eip155:84532/slip44:60",
                amountAtomic: "300000000000000000",
                usdEstimate: nil,
                timestamp: Date().addingTimeInterval(-3600)
            )
        ]

        let model = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: rawTx,
            format: .eip1559UnsignedRlp,
            chainId: 84532,
            approvalId: "a_smurf",
            quoteId: "q_smurf",
            requestCode: "22-CAP-HIT",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "0",
            agentId: "bot",
            agentName: "Bot",
            statedReason: "Small transfer",
            pocketAddress: "0x9999888877776666555544443333222211110000",
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: priorSpend,
            isLocallyFrozen: false
        )

        XCTAssertTrue(model.policyDecision.isBlocked)
        XCTAssertFalse(model.canSign(isLocallyFrozen: false, isBiometryInvalidated: false))

        try await MainActor.run {
            let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let container = AppContainer(
                coreBridge: bridge,
                spendingStore: SpySpendingKeyStore(),
                deviceKeyStore: InMemoryDeviceKeyStore(),
                policyStore: LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json")),
                nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
            )
            let vm = ApprovalInboxViewModel(container: container)
            vm.isUntrustedContextExpanded = true
            vm.selectedApproval = model
            // Selecting an approval MUST reset untrusted context to collapsed!
            XCTAssertFalse(vm.isUntrustedContextExpanded)
            XCTAssertFalse(vm.canApprove(model))
        }
    }

    func testRequoteRejectsSilentConstraintMutationAndForbiddenOAuthScopesBlocked() async throws {
        let bridge = DefaultPostkeyCoreBridge()
        let txA = makeUnsignedEip1559Tx(toHex: "0x111122223333444455556666777788889999AaAA", valueWei: 1_000_000)
        let txMutatedRecipient = makeUnsignedEip1559Tx(toHex: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF", valueWei: 1_000_000)

        let orig = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: txA, format: .eip1559UnsignedRlp, chainId: 84532,
            approvalId: "a1", quoteId: "q1", requestCode: "10-AAA-BBB", sequence: 1,
            expiresAt: Date().addingTimeInterval(60), estimatedL1DataFeeWei: "0",
            agentId: "bot", agentName: "Bot", statedReason: nil,
            pocketAddress: "0x9999888877776666555544443333222211110000",
            addressBook: [], externalVaultAddress: nil, outboundHistory: [],
            spendLimits: .default, spendHistory: [], isLocallyFrozen: false
        )
        let mutated = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: txMutatedRecipient, format: .eip1559UnsignedRlp, chainId: 84532,
            approvalId: "a1", quoteId: "q1", requestCode: "10-AAA-BBB", sequence: 2,
            expiresAt: Date().addingTimeInterval(60), estimatedL1DataFeeWei: "0",
            agentId: "bot", agentName: "Bot", statedReason: nil,
            pocketAddress: "0x9999888877776666555544443333222211110000",
            addressBook: [], externalVaultAddress: nil, outboundHistory: [],
            spendLimits: .default, spendHistory: [], isLocallyFrozen: false
        )

        try await MainActor.run {
            let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let container = AppContainer(
                coreBridge: bridge,
                spendingStore: SpySpendingKeyStore(),
                deviceKeyStore: InMemoryDeviceKeyStore(),
                policyStore: LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json")),
                nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
            )
            XCTAssertThrowsError(try container.assertRequotePreservesReviewedConstraints(original: orig, refreshed: mutated))
        }

        // OAuth scope allowlist check
        XCTAssertTrue(AllowedAgentScope.forbiddenScopes(in: ["portfolio:read", "quote:create"]).isEmpty)
        XCTAssertEqual(
            AllowedAgentScope.forbiddenScopes(in: ["portfolio:read", "wallet:sign", "device:register"]),
            ["wallet:sign", "device:register"]
        )
    }

    func testStandardPocketBackupGateRemainsLockedUntilVerified() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let spyStore = SpySpendingKeyStore()
        let service = RecoveryKitService(coreBridge: bridge, spendingStore: spyStore)

        let (config, generated) = try service.createStandardPocketAndRecoveryKit(passphrase: "correct-horse-battery-staple")
        XCTAssertFalse(config.isBackupVerified, "Funding / Receive QR MUST remain locked before restore verification!")

        // Wrong passphrase fails verification
        let wrongOk = try service.verifyRecoveryKitBeforeFunding(
            kitJson: generated.recoveryKitJson,
            reenteredPassphrase: "wrong-passphrase-1234",
            expectedPocketAddress: config.pocketAddress
        )
        XCTAssertFalse(wrongOk)

        // Right passphrase unlocks verification
        let rightOk = try service.verifyRecoveryKitBeforeFunding(
            kitJson: generated.recoveryKitJson,
            reenteredPassphrase: "correct-horse-battery-staple",
            expectedPocketAddress: config.pocketAddress
        )
        XCTAssertTrue(rightOk)
    }

    @MainActor
    func testOnboardingBackNavigationResetsOnlyUnverifiedWalletAndNeverWipesVerifiedWallet() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let bridge = DefaultPostkeyCoreBridge()
        let policyStore = LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json"))
        let container = AppContainer(
            coreBridge: bridge,
            spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policyStore,
            nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
        )
        let vm = OnboardingViewModel(container: container)
        XCTAssertEqual(vm.step, .welcome)

        // Step 1 -> Step 2 -> Back to Step 1
        vm.proceedFromWelcome()
        XCTAssertEqual(vm.step, .setupStandardPassword)
        vm.goBack()
        XCTAssertEqual(vm.step, .welcome)

        // Create unverified Standard Wallet -> Step 3 -> Back safely clears unverified pocket
        vm.proceedFromWelcome()
        vm.recoveryPassphrase = "correct-horse-battery-staple"
        vm.confirmPassphrase = "correct-horse-battery-staple"
        await vm.createStandardPocket()
        XCTAssertEqual(vm.step, .saveAndVerifyBackup)
        XCTAssertTrue(vm.isStandardPocketPendingVerification)
        vm.goBack()
        XCTAssertEqual(vm.step, .welcome)
        XCTAssertNil(policyStore.pocketConfig)
        XCTAssertNil(vm.generatedRecoveryKitJson)

        // Create Standard Wallet -> verifying WITHOUT saving .postkey file MUST fail closed (#129.6)!
        vm.proceedFromWelcome()
        vm.recoveryPassphrase = "correct-horse-battery-staple"
        vm.confirmPassphrase = "correct-horse-battery-staple"
        await vm.createStandardPocket()
        vm.verificationReentryPassphrase = "correct-horse-battery-staple"
        await vm.verifyBackupBeforeFunding()
        XCTAssertEqual(policyStore.pocketConfig?.isBackupVerified, false, "MUST NOT unlock Receive QR before user saves backup file!")
        XCTAssertNotNil(vm.errorMessage)

        // After saving backup file -> verify succeeds & clearUnverifiedPocket() NEVER wipes verified wallet!
        vm.hasSavedBackupFile = true
        vm.verificationReentryPassphrase = "correct-horse-battery-staple"
        await vm.verifyBackupBeforeFunding()
        XCTAssertEqual(policyStore.pocketConfig?.isBackupVerified, true)
        XCTAssertNil(vm.generatedRecoveryKitJson) // Purged from RAM upon verify!

        policyStore.clearUnverifiedPocket()
        XCTAssertNotNil(policyStore.pocketConfig, "Verified wallet MUST NEVER be cleared by clearUnverifiedPocket()!")
    }

    @MainActor
    func testConnectAIMcpServerUrlConfigSnippetSafeScopesAndLiveWorkerWireSchemas() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let bridge = DefaultPostkeyCoreBridge()
        let policyStore = LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json"))
        policyStore.savePairedWorker(
            PairedWorkerConfig(
                workerURL: URL(string: "https://wallet.example.com/")!,
                workerId: "postkey-example-1",
                workerPubEd25519Base64Url: "AAAA",
                workerPubMlDsa65Base64Url: "BBBB",
                workerPubFingerprint: "fp123",
                deviceId: "ios-1",
                pocketId: "p-1",
                pairedAt: Date()
            )
        )
        let container = AppContainer(
            coreBridge: bridge,
            spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policyStore,
            nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
        )
        let vm = OAuthConsentViewModel(container: container)

        // #129.5: Defaults include ALL 6 safe scopes (including approval:cancel!)
        XCTAssertEqual(vm.selectedNewTokenScopes, Set(AllowedAgentScope.allCases))
        XCTAssertTrue(vm.selectedNewTokenScopes.contains(.approvalCancel))

        // #129.4: CLI snippet uses `postkey login --url <base>` and NEVER passes secret via `--token`!
        XCTAssertEqual(vm.mcpServerURLString, "https://wallet.example.com/mcp")
        let mcpSnippet = vm.readyToUseConfigSnippet(agentLabel: AgentPreset.claude.rawValue, token: "pk_test_123")
        XCTAssertTrue(mcpSnippet.contains("https://wallet.example.com/mcp"))
        XCTAssertTrue(mcpSnippet.contains("Bearer pk_test_123"))
        let cliSnippet = vm.readyToUseConfigSnippet(agentLabel: AgentPreset.cli.rawValue, token: "pk_test_123")
        XCTAssertEqual(cliSnippet, "postkey login --url https://wallet.example.com")
        XCTAssertFalse(cliSnippet.contains("--token"))
        XCTAssertFalse(cliSnippet.contains("pk_test_123"))

        vm.newlyMintedSecretToken = "pk_test_123"
        vm.clearNewlyMintedToken()
        XCTAssertNil(vm.newlyMintedSecretToken)

        // #129.1: Live Worker GET /v1/device/tokens JSON (`name`, `client_id`, `token_type`, `revoked`) + POST `"name"`
        let mintReqData = try JSONEncoder().encode(MintTokenRequest(name: "Grok Bot", scopes: ["portfolio:read"]))
        let mintReqObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: mintReqData) as? [String: Any])
        XCTAssertEqual(mintReqObj["name"] as? String, "Grok Bot")

        let liveTokensJson = """
        [
          {
            "token_id": "tok_active_1",
            "token_type": "static",
            "client_id": "static_tok_active_1",
            "name": "Grok Bot",
            "scopes": ["portfolio:read", "approval:cancel"],
            "revoked": false,
            "expires_at": null,
            "created_at": 1750000000,
            "revoked_at": null
          },
          {
            "token_id": "tok_revoked_2",
            "token_type": "static",
            "client_id": "static_tok_revoked_2",
            "name": "Old Bot",
            "scopes": ["portfolio:read"],
            "revoked": true,
            "expires_at": null,
            "created_at": 1750000001,
            "revoked_at": 1750000100
          },
          {
            "token_id": "tok_refresh_3",
            "token_type": "oauth_refresh",
            "client_id": "https://grok.x.ai/mcp.json",
            "name": "Grok OAuth",
            "scopes": ["portfolio:read"],
            "revoked": false,
            "expires_at": 1760000000,
            "created_at": 1750000002,
            "revoked_at": null
          }
        ]
        """
        vm.tokens = try JSONDecoder().decode([ScopedBearerTokenInfo].self, from: Data(liveTokensJson.utf8))
        XCTAssertEqual(vm.activeConnectedAgents.count, 1)
        XCTAssertEqual(vm.activeConnectedAgents.first?.label, "Grok Bot")
        XCTAssertEqual(vm.activeConnectedAgents.first?.effectiveClientId, "static_tok_active_1")

        // #129.2: CIMD URL `client_id` percent-encodes safely as a single URL path segment!
        let encodedCimd = try WorkerAPIClient.encodeClientIdPathSegment("https://grok.x.ai/mcp.json")
        XCTAssertFalse(encodedCimd.contains("/"))
        XCTAssertFalse(encodedCimd.contains(":"))
        XCTAssertEqual(encodedCimd.removingPercentEncoding, "https://grok.x.ai/mcp.json")
        XCTAssertThrowsError(try WorkerAPIClient.encodeClientIdPathSegment("bad\nid"))

        // #129.3: Live Worker `pending_submitted_txs` (`chain` slug, no `chain_id`) & `event_log` (`created_at`) decode cleanly!
        let freezeTxJson = #"{"approval_id":"a_1","chain":"base-sepolia","state":"SUBMITTED","tx_hash":"0xabc"}"#
        let freezeTx = try JSONDecoder().decode(WorkerPendingSubmittedTx.self, from: Data(freezeTxJson.utf8))
        XCTAssertEqual(freezeTx.displayChain, "base-sepolia")
        XCTAssertNil(freezeTx.chainId)

        let auditEventJson = #"{"seq":4,"event_type":"TOKEN_MINTED","actor":"device:ios-1","prev_hash":"00","event_hash":"11","created_at":1750000999}"#
        let auditEvent = try JSONDecoder().decode(WorkerAuditEvent.self, from: Data(auditEventJson.utf8))
        XCTAssertEqual(auditEvent.timestamp, 1750000999)
        XCTAssertEqual(auditEvent.actor, "device:ios-1")

        // #129.7: SafeBackupFileReader caps file imports at 256 KB!
        let oversizedURL = tempDir.appendingPathComponent("huge.postkey")
        try Data(repeating: 0x41, count: SafeBackupFileReader.maxBackupBytes + 64).write(to: oversizedURL)
        XCTAssertThrowsError(try SafeBackupFileReader.readUtf8File(url: oversizedURL))
    }
}

extension ClearSigningViewModelTests {
    @MainActor
    func testAppSetupSeparatesDepositLinkAndExpiredPairingInputs() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = LocalPolicyStore(storageURL: root.appendingPathComponent("policy.json"))
        let container = AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(), spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(), policyStore: policy,
            nonceTracker: NonceTrackerStore(storageURL: root.appendingPathComponent("nonce.json"))
        )
        let apps = OAuthConsentViewModel(container: container)
        let pairing = PairingViewModel(container: container)
        let address = "0x0123456789abcdef0123456789abcdef01234567"
        policy.savePocketConfiguration(PocketConfiguration(
            pocketMode: .standardEOA, pocketAddress: address, smartAccountP256PubKeyHex: nil,
            ledgerBackupOwnerAddress: nil, smartAccountFactoryAddress: nil, smartAccountSaltHex: nil,
            isBackupVerified: true, createdAt: Date()
        ))
        XCTAssertEqual(apps.mcpServerURLString, PostkeyDeployment.origin?.appendingPathComponent("mcp").absoluteString)
        for input in [address, "https://wallet.example.com/mcp", "123456"] {
            await pairing.handleScannedQRString(input)
            let guidance = try XCTUnwrap(pairing.errorMessage)
            XCTAssertTrue(guidance.contains("QR code"))
            XCTAssertFalse(guidance.contains("private setup"))
            XCTAssertFalse(guidance.contains("pnpm"))
            XCTAssertEqual(pairing.step, .scanQR)
        }
        let expired = PairingQRPayload(v: "postkey/v1", workerUrl: "https://wallet.example.com",
                                      workerId: "test", pairingNonce: "test", expiresAt: 1,
                                      workerPubFingerprint: "test", macKey: "test")
        await pairing.handleScannedQRString(String(decoding: try JSONEncoder().encode(expired), as: UTF8.self))
        XCTAssertTrue(try XCTUnwrap(pairing.errorMessage).contains("expired"))
        XCTAssertNil(policy.pairedWorker)
        XCTAssertNil(apps.newlyMintedSecretToken)
    }
}

extension ClearSigningViewModelTests {
    func testGrokBotLabelRequiresPublishedClientAndBotCallback() {
        let client = "https://cursor.com/oauth/mcp-client.json"
        let callback = "https://www.cursor.com/bot/mcp/oauth/callback"
        func request(_ id: String, _ uri: String) -> PendingOAuthConsentDTO {
            PendingOAuthConsentDTO(consentId: "c", clientId: id, clientName: "Cursor", redirectUri: uri,
                                   scopes: ["portfolio:read"], verificationCode: "123456",
                                   createdAt: nil, requestedAt: nil, expiresAt: 100)
        }
        XCTAssertTrue(request(client, callback).isGrokBot)
        XCTAssertFalse(request("test", callback).isGrokBot)
        XCTAssertFalse(request(client, callback + "?different").isGrokBot)
        XCTAssertFalse(request(client, "https://www.cursor.com/agents/mcp/oauth/callback").isGrokBot)
    }

    @MainActor
    func testGrokConsentUsesDeviceIdentityAndKeepsPaymentKeysLocked() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = LocalPolicyStore(storageURL: root.appendingPathComponent("policy.json"))
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [AppConsentFixture.self]
        let spending = SpySpendingKeyStore()
        let container = AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(), spendingStore: spending,
            deviceKeyStore: InMemoryDeviceKeyStore(), policyStore: policy,
            nonceTracker: NonceTrackerStore(storageURL: root.appendingPathComponent("nonce.json")),
            urlSession: URLSession(configuration: config)
        )
        let apps = OAuthConsentViewModel(container: container)
        policy.savePocketConfiguration(PocketConfiguration(
            pocketMode: .standardEOA, pocketAddress: "0x0123456789abcdef0123456789abcdef01234567",
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil, smartAccountFactoryAddress: nil,
            smartAccountSaltHex: nil, isBackupVerified: true, createdAt: Date()
        ))
        policy.savePairedWorker(PairedWorkerConfig(
            workerURL: URL(string: "https://postkey.test")!, workerId: "test",
            workerPubEd25519Base64Url: "example", workerPubMlDsa65Base64Url: "example",
            workerPubFingerprint: "example", deviceId: "test", pocketId: "test", pairedAt: Date()
        ))
        XCTAssertEqual(apps.mcpServerURLString, "https://postkey.test/mcp")
        await container.refreshInboxNow()
        let request = try XCTUnwrap(apps.pendingConsents.first)
        XCTAssertEqual(request.clientName, "Grok Bot")
        XCTAssertEqual(request.redirectHost, "localhost:4545")
        XCTAssertEqual(request.verificationCode, "123456")
        await apps.decideConsent(request, approve: true)
        XCTAssertNil(apps.errorMessage)
        XCTAssertNotNil(apps.connectionMessage)
        XCTAssertNil(apps.newlyMintedSecretToken)
        XCTAssertEqual(spending.unwrapCount, 0)
        XCTAssertEqual(spending.signCount, 0)
        // Until the browser exchanges the code there is no app credential to show.
        XCTAssertTrue(apps.activeConnectedAgents.isEmpty)
    }
}

private final class AppConsentFixture: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, request.value(forHTTPHeaderField: "X-Postkey-Signature") != nil else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let body: String
        switch (request.httpMethod, url.path) {
        case ("GET", "/v1/device/inbox"):
            body = """
            {"frozen":false,"pending_approvals":[],"pending_consents":[{
              "consent_id":"c_1","client_id":"test","client_name":"Grok Bot",
              "redirect_uri":"http://localhost:4545/callback","scopes":["portfolio:read"],
              "verification_code":"123456","expires_at":\(Int64(Date().timeIntervalSince1970) + 60)}]}
            """
        case ("POST", "/v1/device/oauth/consents/c_1/decision"):
            body = "{}"
        default:
            client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
            return
        }
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
