import XCTest
@testable import Postkey

final class ClearSigningViewModelTests: XCTestCase {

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
}
