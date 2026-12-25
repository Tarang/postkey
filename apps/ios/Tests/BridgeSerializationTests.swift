import XCTest
@testable import Postkey

final class BridgeSerializationTests: XCTestCase {

    func testDeterministicCBORShortestIntsAndBytewiseKeyOrder() {
        // RFC 8949 §4.2.1: map keys sorted by bytewise CBOR encoding (length prefix first!)
        // "b" (0x61 62) < "aa" (0x62 61 61)
        let cbor = DeterministicCBOR.encode(.map([
            "aa": .uint(24),
            "b": .uint(1)
        ]))
        // Expected: 0xa2 (map 2), 0x61 0x62 ("b"), 0x01 (1), 0x62 0x61 0x61 ("aa"), 0x18 0x18 (uint 24)
        let expected = Data([0xa2, 0x61, 0x62, 0x01, 0x62, 0x61, 0x61, 0x18, 0x18])
        XCTAssertEqual(cbor, expected)
    }

    func testWorkerAPIClientEnforcesHTTPSAndSignsQueryString() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let deviceHandle = try bridge.generateDeviceIdentity(deviceId: "ios-unit-1")
        let client = WorkerAPIClient(coreBridge: bridge, allowLoopbackHttpInDebug: false)

        // Plain HTTP origin MUST be rejected
        XCTAssertThrowsError(try client.validateWorkerOrigin(URL(string: "http://evil.example.com")!))
        XCTAssertNoThrow(try client.validateWorkerOrigin(URL(string: "https://postkey.example.workers.dev")!))

        let worker = PairedWorkerConfig(
            workerURL: URL(string: "https://postkey.example.workers.dev")!,
            workerId: "w_01",
            workerPubEd25519Base64Url: "AAAA",
            workerPubMlDsa65Base64Url: "BBBB",
            workerPubFingerprint: "11223344",
            deviceId: deviceHandle.deviceId,
            pocketId: "p_01",
            pairedAt: Date()
        )

        let req = try client.buildSignedDeviceURLRequest(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/events?since_seq=10&limit=50",
            bodyBytes: Data()
        )

        XCTAssertEqual(req.url?.absoluteString, "https://postkey.example.workers.dev/v1/device/events?since_seq=10&limit=50")
        XCTAssertEqual(req.value(forHTTPHeaderField: "X-Postkey-Device-Id"), "ios-unit-1")
        XCTAssertNotNil(req.value(forHTTPHeaderField: "X-Postkey-Timestamp"))
        XCTAssertNotNil(req.value(forHTTPHeaderField: "X-Postkey-Nonce"))

        // Composite LAMPS signature MUST decode to exact 3373 bytes (64B Ed25519 || 3309B ML-DSA-65)
        let sigHeader = try XCTUnwrap(req.value(forHTTPHeaderField: "X-Postkey-Signature"))
        let sigBytes = try XCTUnwrap(WireEncoding.base64UrlDecode(sigHeader))
        XCTAssertEqual(sigBytes.count, 3373)
    }

    func testWireModelsMatchWorkerContractAndNeverIncludeRawSignedTxInDecision() throws {
        // Pairing QR round-trip
        let qrJson = """
        {
          "v": "postkey/v1",
          "worker_url": "https://postkey.example.workers.dev",
          "worker_id": "w_abc",
          "pairing_nonce": "nonce_123",
          "expires_at": 1900000000,
          "worker_pub_fingerprint": "aabbccdd",
          "mac_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }
        """
        let qr = try JSONDecoder().decode(PairingQRPayload.self, from: Data(qrJson.utf8))
        XCTAssertEqual(qr.workerId, "w_abc")
        XCTAssertEqual(qr.expiresAt, 1900000000)

        // Decision payload strictly carries decision + tx_hash + nonce — NEVER raw signed tx bytes!
        let decision = ApprovalDecisionRequest(decision: "submitted", txHash: "0xabc123", nonce: 9, reasonCode: nil)
        let encoded = try JSONEncoder().encode(decision)
        let dict = try XCTUnwrap(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(dict["decision"] as? String, "submitted")
        XCTAssertEqual(dict["tx_hash"] as? String, "0xabc123")
        XCTAssertEqual(dict["nonce"] as? UInt64, 9)
        XCTAssertNil(dict["signed_tx"])
        XCTAssertNil(dict["raw_tx"])
    }

    func testRecoveryKitAuthenticatesArgon2idParamsInAAD() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let generated = try bridge.generateEoaPocketWithRecoveryKit(passphrase: "super-secret-recovery-passphrase")

        // Verify Argon2id KDF parameters present in exported kit
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(generated.recoveryKitJson.utf8)) as? [String: Any])
        XCTAssertEqual(obj["format"] as? String, "postkey-recovery/v1")
        XCTAssertEqual(obj["kdf"] as? String, "argon2id")
        XCTAssertEqual(obj["m_cost_kib"] as? Int, 65536)
        XCTAssertEqual(obj["t_cost"] as? Int, 3)
        XCTAssertEqual(obj["p_cost"] as? Int, 4)

        // Tampering with KDF parameter `m_cost_kib` MUST fail AAD authentication!
        let tampered = generated.recoveryKitJson.replacingOccurrences(of: "65536", with: "65537")
        XCTAssertFalse(
            try bridge.verifyRecoveryKitRestore(
                kitJson: tampered,
                passphrase: "super-secret-recovery-passphrase",
                expectedAddress: generated.handle.address
            )
        )
    }

    func testExactDecimalFormattingWithoutFloatingPointDrift() {
        XCTAssertEqual(WireEncoding.formatAtomicDecimal("50000000", decimals: 6), "50")
        XCTAssertEqual(WireEncoding.formatAtomicDecimal("1234567", decimals: 6), "1.234567")
        XCTAssertEqual(WireEncoding.formatAtomicDecimal("1000000000000000001", decimals: 18), "1.000000000000000001")
        XCTAssertEqual(WireEncoding.formatAtomicDecimal("0", decimals: 18), "0")
    }

    /// Cross-component golden vector test matching `contracts/abi/postkey-contracts.v1.json` (#18) byte-for-byte,
    /// DERIVING `initCodeHash` DIRECTLY FROM BUNDLED `PostkeySmartAccountCreationCode.hex` (initCodeHashHex == nil)!
    func testSmartPocketUserOp121BytePreimage65ByteSigAndCreate2GoldenVector() throws {
        let bridge = DefaultPostkeyCoreBridge()

        // 1. Exact CREATE2 golden vector from refreshed contracts/abi/postkey-contracts.v1.json (#18)
        //    WITHOUT passing any caller-supplied initCodeHashHex!
        let ownerQx = "f5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e"
        let ownerQy = "fe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd"
        let predicted = try bridge.computeSmartAccountAddress(
            p256PubKeyRaw64Hex: "0x" + ownerQx + ownerQy,
            backupOwnerAddress: "0x1ED6e200000000000000000000000000000057a9",
            factoryAddress: "0x1111111111111111111111111111111111111111",
            saltHex: "0x00",
            recoveryDelay: 0,
            initCodeHashHex: nil
        )
        XCTAssertEqual(predicted, "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1")

        // 2. Exact 121-byte UserOp preimage (`postkey.userop.v1` || uint256(chainId) || account || entryPoint || userOpHash)
        let preimage = try bridge.buildSmartAccountUserOpSigningPayload(
            chainId: 84532,
            accountAddress: predicted,
            entryPoint: SupportedChain.baseSepolia.entryPointV07,
            userOpHashHex: "0x" + String(repeating: "ab", count: 32)
        )
        XCTAssertEqual(preimage.count, 121)
        XCTAssertEqual(String(decoding: preimage.prefix(17), as: UTF8.self), "postkey.userop.v1")

        // 3. Exact 65-byte `0x01 || r || s` wire signature
        let r = Data(repeating: 0x33, count: 32)
        var s = Data(repeating: 0x00, count: 32)
        s[31] = 0x07
        let finalizedJson = try bridge.finalizeP256UserOp(
            unsignedUserOpJson: #"{"sender":"0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"}"#,
            signature: P256RawSignature(r: r, s: s)
        )
        let parsed = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(finalizedJson.utf8)) as? [String: Any])
        let sigHex = try XCTUnwrap(parsed["signature"] as? String)
        let sigBytes = try XCTUnwrap(WireEncoding.hexToData(sigHex))
        XCTAssertEqual(sigBytes.count, 65)
        XCTAssertEqual(sigBytes[0], 0x01)
    }

    func testSmartAccountUserOpDecoderStrictlyAbiDecodesExecuteGuardedSwapAndComputesCanonicalUserOpHash() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let swapGuard = "0x2222222222222222222222222222222222222222"
        let baseSepoliaUsdc = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
        let pinnedZeroExRouter = "0x0000000000001fF3684f28c67538d4D072C22734"
        let allowanceTarget = "0x0000000000001fF3684f28c67538d4D072C22734"

        func abiAddr(_ hex: String) -> Data {
            Data(repeating: 0, count: 12) + WireEncoding.hexToData(hex)!
        }
        func abiUInt64(_ v: UInt64) -> Data {
            var d = Data(repeating: 0, count: 24)
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
            return d
        }

        // Encode PostkeySmartAccount.executeGuardedSwap(address swapGuard, GuardedSwapParams params) (0xd9ef606a)
        let deadline = UInt64(Date().timeIntervalSince1970) + 300
        var callData = Data([0xd9, 0xef, 0x60, 0x6a])
        callData.append(abiAddr(swapGuard))
        callData.append(abiUInt64(64)) // tuple offset = 64
        // GuardedSwapParams tuple (9 head words = 288 bytes):
        callData.append(abiUInt64(deadline))         // deadline
        callData.append(abiAddr(baseSepoliaUsdc))    // tokenIn = Base Sepolia USDC
        callData.append(abiAddr("0x0000000000000000000000000000000000000000")) // tokenOut = native ETH
        callData.append(abiUInt64(25_000_000))       // amountIn = 25 USDC
        callData.append(abiUInt64(25_000_000))       // maxSpend = 25 USDC
        callData.append(abiUInt64(10_000_000_000_000_000)) // minGain = 0.01 ETH
        callData.append(abiAddr(pinnedZeroExRouter)) // router (pinned 0x v2)
        callData.append(abiAddr(allowanceTarget))    // allowanceTarget
        callData.append(abiUInt64(288))              // routerData offset within tuple
        callData.append(abiUInt64(4))                // routerData length = 4 bytes
        callData.append(Data([0x12, 0x34, 0x56, 0x78]) + Data(repeating: 0, count: 28))

        // Pack accountGasLimits = verificationGasLimit(100_000) || callGasLimit(200_000)
        // Pack gasFees = maxPriorityFee(1_000_000) || maxFeePerGas(1_000_000_000)
        let accountGasLimits = Data(repeating: 0, count: 12) + Data([0x00, 0x01, 0x86, 0xa0])
            + Data(repeating: 0, count: 12) + Data([0x00, 0x03, 0x0d, 0x40])
        let gasFees = Data(repeating: 0, count: 12) + Data([0x00, 0x0f, 0x42, 0x40])
            + Data(repeating: 0, count: 12) + Data([0x3b, 0x9a, 0xca, 0x00])

        let opDict: [String: Any] = [
            "entryPoint": SupportedChain.baseSepolia.entryPointV07,
            "sender": pocket,
            "nonce": "0x2",
            "initCode": "0x",
            "callData": WireEncoding.dataToHex(callData),
            "accountGasLimits": WireEncoding.dataToHex(accountGasLimits),
            "preVerificationGas": "0xc350", // 50_000
            "gasFees": WireEncoding.dataToHex(gasFees),
            "paymasterAndData": "0x",
            // Hostile forged userOpHash in JSON MUST be ignored!
            "userOpHash": "0x" + String(repeating: "ff", count: 32)
        ]
        let opBytes = try JSONSerialization.data(withJSONObject: opDict)

        let model = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: opBytes,
            format: .erc4337PackedUserOp,
            chainId: 84532,
            approvalId: "a_swap",
            quoteId: "q_swap",
            requestCode: "55-SWP-GRD",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "10000000000000",
            agentId: "bot",
            agentName: "Bot",
            statedReason: nil,
            pocketAddress: pocket,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            isLocallyFrozen: false
        )

        XCTAssertEqual(model.guaranteed.spendAmountDisplay, "25 USDC")
        XCTAssertEqual(model.guaranteed.minimumReceiveDisplay, "0.01 ETH")
        XCTAssertEqual(model.guaranteed.recipientTrust, .ownPocket)
        XCTAssertEqual(model.guaranteed.nonce, 2)

        // Full policy-checked Smart Account hardware signing prep:
        // ignores forged userOpHash, returns exact 121-byte preimage & real nonce!
        let hwOp = try bridge.prepareSmartAccountUserOpForHardwareSigning(
            userOpPayload: opBytes,
            chainId: 84532,
            entryPoint: SupportedChain.baseSepolia.entryPointV07,
            displayModel: model,
            pocketAddress: pocket,
            smartAccountFactoryAddress: nil,
            expectedSwapGuardAddress: swapGuard,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            mutedAgents: [],
            rejectionBackoff: [:],
            pendingBroadcasts: [],
            isLocallyFrozen: false
        )
        XCTAssertNotEqual(hwOp.userOpHashHex, "0x" + String(repeating: "ff", count: 32))
        XCTAssertEqual(hwOp.nonce, 2)
        let preimage121 = try XCTUnwrap(WireEncoding.hexToData(hwOp.signingPayload121Hex))
        XCTAssertEqual(preimage121.count, 121)
        XCTAssertEqual(String(decoding: preimage121.prefix(17), as: UTF8.self), "postkey.userop.v1")

        // Sender spoofing (local pocketAddress != op.sender) MUST be hard-blocked!
        XCTAssertThrowsError(
            try bridge.prepareSmartAccountUserOpForHardwareSigning(
                userOpPayload: opBytes,
                chainId: 84532,
                entryPoint: SupportedChain.baseSepolia.entryPointV07,
                displayModel: model,
                pocketAddress: "0x9999999999999999999999999999999999999999",
                smartAccountFactoryAddress: nil,
                expectedSwapGuardAddress: swapGuard,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                mutedAgents: [],
                rejectionBackoff: [:],
                pendingBroadcasts: [],
                isLocallyFrozen: false
            )
        )

        // Locally frozen wallet MUST refuse Smart Account hardware signing!
        XCTAssertThrowsError(
            try bridge.prepareSmartAccountUserOpForHardwareSigning(
                userOpPayload: opBytes,
                chainId: 84532,
                entryPoint: SupportedChain.baseSepolia.entryPointV07,
                displayModel: model,
                pocketAddress: pocket,
                smartAccountFactoryAddress: nil,
                expectedSwapGuardAddress: swapGuard,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                mutedAgents: [],
                rejectionBackoff: [:],
                pendingBroadcasts: [],
                isLocallyFrozen: true
            )
        )
    }

    func testWebSocketOriginPinningAndCleartextInboxRejection() async throws {
        let workerURL = URL(string: "https://postkey.example.workers.dev")!
        XCTAssertNoThrow(
            try PendingInboxService.validateWebSocketURL(
                URL(string: "wss://postkey.example.workers.dev/v1/ws?ticket=pkw_123")!,
                pinnedWorkerURL: workerURL
            )
        )
        // Cross-host WS rejected
        XCTAssertThrowsError(
            try PendingInboxService.validateWebSocketURL(
                URL(string: "wss://evil.attacker.com/v1/ws?ticket=pkw_123")!,
                pinnedWorkerURL: workerURL
            )
        )
        // Bearer token in WS query rejected
        XCTAssertThrowsError(
            try PendingInboxService.validateWebSocketURL(
                URL(string: "wss://postkey.example.workers.dev/v1/ws?token=secret")!,
                pinnedWorkerURL: workerURL
            )
        )

        // Cleartext inbox item without sealed_envelope MUST fail closed!
        try await MainActor.run {
            let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let bridge = DefaultPostkeyCoreBridge()
            let device = try bridge.generateDeviceIdentity(deviceId: "ios-inbox-test")
            let inbox = PendingInboxService(
                workerClient: WorkerAPIClient(coreBridge: bridge),
                coreBridge: bridge,
                verifier: IndependentVerifierService(),
                policyStore: LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json")),
                authLog: AuthorizationLogStore(coreBridge: bridge, storageURL: tempDir.appendingPathComponent("l.json"))
            )
            let cleartextItem = PendingApprovalWireItem(
                approvalId: "a_clear",
                quoteId: "q_clear",
                requestCode: "11-CLR-BAD",
                state: .pendingApproval,
                chainId: 84532,
                sequence: 1,
                expiresAt: Int64(Date().timeIntervalSince1970) + 60,
                createdAt: Int64(Date().timeIntervalSince1970),
                clientId: "bot",
                clientName: "Bot",
                agentName: "Bot",
                statedReason: nil,
                sealedEnvelope: nil,
                unsignedPayloadHex: "0x02c0",
                executionPayloadFormat: .eip1559UnsignedRlp,
                workerPayloadSignature: "AAAA",
                estimatedL1DataFeeAtomic: "0"
            )
            let worker = PairedWorkerConfig(
                workerURL: workerURL,
                workerId: "w_01",
                workerPubEd25519Base64Url: "AAAA",
                workerPubMlDsa65Base64Url: "BBBB",
                workerPubFingerprint: "fp",
                deviceId: device.deviceId,
                pocketId: "p_01",
                pairedAt: Date()
            )
            let pocket = PocketConfiguration(
                pocketMode: .standardEOA,
                pocketAddress: "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
                smartAccountP256PubKeyHex: nil,
                ledgerBackupOwnerAddress: nil,
                smartAccountFactoryAddress: nil,
                smartAccountSaltHex: nil,
                isBackupVerified: true,
                createdAt: Date()
            )
            XCTAssertThrowsError(try inbox.decodeSingleWireItem(item: cleartextItem, worker: worker, pocket: pocket, deviceHandle: device))
        }
    }

    func testPairingCommitmentMatchesWorker6DigitFormatAndWorkerFingerprintIsBase64UrlSha256() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let code = try bridge.computePairingCommitment(
            workerId: "w_01",
            pairingNonce: "nonce_abc",
            workerChallengeNonce: "chal_xyz",
            deviceId: "ios-1",
            pocketAddress: "0x7996f42710e4ccc307bac2a27cDD688657D47113"
        )
        XCTAssertEqual(code.count, 7) // XXX-XXX
        XCTAssertEqual(code[code.index(code.startIndex, offsetBy: 3)], "-")
        XCTAssertTrue(code.replacingOccurrences(of: "-", with: "").allSatisfy(\.isNumber))

        let fp = try PairingViewModel.computeWorkerFingerprint(
            ed25519: WireEncoding.base64UrlEncode(Data(repeating: 0x01, count: 32)),
            mldsa65: WireEncoding.base64UrlEncode(Data(repeating: 0x02, count: 1952))
        )
        let fpBytes = try XCTUnwrap(WireEncoding.base64UrlDecode(fp))
        XCTAssertEqual(fpBytes.count, 32)
    }

    // MARK: - Audit Round 2 (#63) Regression Tests

    func testRustFfiCodecsMatchExactRustSerdeSchemas() throws {
        // 1. UsdMicros MUST serialize as base-10 JSON strings (NEVER JSON numbers!)
        XCTAssertEqual(RustFfiCodecs.decimalUsdToMicrosString("500.00"), "500000000")
        XCTAssertEqual(RustFfiCodecs.decimalUsdToMicrosString("12.345678"), "12345678")
        XCTAssertEqual(RustFfiCodecs.decimalUsdToMicrosString("0.01"), "10000")
        XCTAssertNil(RustFfiCodecs.decimalUsdToMicrosString("-5.00"))

        // 2. PolicyState JSON exact Rust schema: string UsdMicros, structured agent_fatigue, pending_broadcast_txs, muted_agents
        let spendEntry = SpendHistoryEntry(
            approvalId: "a_1",
            assetId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            amountAtomic: "25000000",
            usdEstimate: "25.00",
            timestamp: Date(timeIntervalSince1970: 1_750_000_000)
        )
        let pendingTx = PendingBroadcastRecord(
            approvalId: "a_pending",
            chainId: 84532,
            pocketAddress: "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
            nonce: 7,
            txHash: "0x" + String(repeating: "ab", count: 32),
            state: .submitted,
            broadcastAt: Date(timeIntervalSince1970: 1_750_000_100),
            rpcEndpointHost: "sepolia.base.org"
        )
        let policyJson = try RustFfiCodecs.encodePolicyStateJson(
            pocketAddress: "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [spendEntry],
            mutedAgents: ["spam-bot"],
            rejectionBackoff: [
                "noisy-bot": RejectionBackoffState(
                    consecutiveRejections: 3,
                    cooldownUntil: Date(timeIntervalSince1970: 1_750_001_000),
                    autoSuspended: true
                )
            ],
            pendingBroadcasts: [pendingTx],
            isLocallyFrozen: true
        )
        let policyObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(policyJson.utf8)) as? [String: Any])
        let limits = try XCTUnwrap(policyObj["limits"] as? [String: Any])
        XCTAssertEqual(limits["rolling_usd_limit"] as? String, "500000000")
        XCTAssertEqual(limits["single_tx_usd_limit"] as? String, "500000000")
        XCTAssertEqual(limits["max_fee_usd_limit"] as? String, "15000000")
        let historyArr = try XCTUnwrap(policyObj["spend_history"] as? [[String: Any]])
        XCTAssertEqual(historyArr.first?["usd_micros"] as? String, "25000000")
        XCTAssertEqual(policyObj["muted_agents"] as? [String], ["spam-bot"])
        let fatigueMap = try XCTUnwrap(policyObj["agent_fatigue"] as? [String: [String: Any]])
        XCTAssertEqual(fatigueMap["noisy-bot"]?["consecutive_rejections"] as? Int, 3)
        XCTAssertEqual(fatigueMap["noisy-bot"]?["auto_suspended"] as? Bool, true)
        let freezeObj = try XCTUnwrap(policyObj["freeze"] as? [String: Any])
        let pendingArr = try XCTUnwrap(freezeObj["pending_broadcast_txs"] as? [[String: Any]])
        XCTAssertEqual(pendingArr.count, 1)
        XCTAssertEqual(pendingArr[0]["nonce"] as? Int, 7)

        // 3. EvaluationContext JSON string UsdMicros + swap contexts + real L1 fee
        let ctxJson = try RustFfiCodecs.encodeEvaluationContextJson(
            nowUnix: 1_750_000_200,
            agentId: "bot-1",
            agentName: "Bot 1",
            statedReason: "Pay vendor",
            requestCode: "12-ABC-DEF",
            estimatedL1DataFeeWei: "123456",
            spendUsdMicros: "25000000",
            maxFeeUsdMicros: "500000",
            oracleExpectedOutAtomic: "9999000"
        )
        let ctxObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(ctxJson.utf8)) as? [String: Any])
        XCTAssertEqual(ctxObj["estimated_l1_data_fee_wei"] as? String, "123456")
        XCTAssertEqual(ctxObj["spend_usd_micros"] as? String, "25000000")
        XCTAssertEqual(ctxObj["max_fee_usd_micros"] as? String, "500000")
        XCTAssertEqual(ctxObj["oracle_expected_out_atomic"] as? String, "9999000")

        // 4. DecryptedApprovalPayload matches Rust wire.rs `"unsigned_tx_bytes_hex"`
        let decryptedJson = """
        {
          "approval_id": "a_1",
          "quote_id": "q_1",
          "request_code": "12-ABC-345",
          "chain_id": 84532,
          "sequence": 1,
          "expires_at": 1900000000,
          "tx_kind": "eip1559",
          "unsigned_tx_bytes_hex": "0x02c0",
          "estimated_l1_data_fee_wei": "1000",
          "agent_id": "agent-1",
          "agent_name": "Agent",
          "stated_reason": "test"
        }
        """
        let decodedPayload = try JSONDecoder().decode(DecryptedApprovalPayload.self, from: Data(decryptedJson.utf8))
        XCTAssertEqual(decodedPayload.unsignedTxHex, "0x02c0")

        // 5. PairingBootstrapPayload (`domain` + `[Int]` byte arrays) & PairingPopTranscript (`domain`, NO `version`)
        let pubKeys = DevicePublicKeysDTO(
            deviceAuthPubEd25519: WireEncoding.base64UrlEncode(Data([1, 2, 3, 4])),
            deviceAuthPubMlDsa65: WireEncoding.base64UrlEncode(Data([5, 6])),
            deviceKemPubX25519: WireEncoding.base64UrlEncode(Data([7, 8])),
            deviceKemPubMlKem768: WireEncoding.base64UrlEncode(Data([9, 10])),
            kemKeyVersion: 1
        )
        let bootJson = try RustFfiCodecs.encodePairingBootstrapJson(
            PairingBootstrapMacInput(
                workerId: "w_01",
                pairingNonce: "pn_1",
                expiresAt: 1900000000,
                macKeyBase64Url: WireEncoding.base64UrlEncode(Data(repeating: 0xAA, count: 32)),
                deviceId: "ios-1",
                publicKeys: pubKeys,
                pocketAddress: "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
                pocketMode: .standardEOA,
                pocketPubKey: WireEncoding.base64UrlEncode(Data([0x04, 0x11])),
                backupOwner: nil,
                factoryAddress: nil,
                accountSalt: nil
            )
        )
        let bootObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(bootJson.utf8)) as? [String: Any])
        XCTAssertEqual(bootObj["domain"] as? String, "postkey/v1/pair-bootstrap")
        XCTAssertEqual(bootObj["device_auth_pub_ed25519"] as? [Int], [1, 2, 3, 4])
        XCTAssertEqual(bootObj["pocket_pub_key"] as? [Int], [4, 17])

        let popJson = try RustFfiCodecs.encodePairingPopJson(
            workerId: "w_01",
            pairingNonce: "pn_1",
            workerChallengeNonce: "wc_1",
            deviceId: "ios-1",
            pocketAddress: "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
            pocketMode: .standardEOA,
            backupOwner: nil,
            factoryAddress: nil,
            accountSalt: nil
        )
        let popObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(popJson.utf8)) as? [String: Any])
        XCTAssertEqual(popObj["domain"] as? String, "postkey/v1/pair-pop")
        XCTAssertNil(popObj["version"])
    }

    func testSmartAccountSnakeCaseUserOpAndBundlerCamelCaseTranslator() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let recipient = "0x7996f42710e4ccc307bac2a27cDD688657D47113"

        func abiAddr(_ hex: String) -> Data {
            Data(repeating: 0, count: 12) + WireEncoding.hexToData(hex)!
        }
        func abiUInt64(_ v: UInt64) -> Data {
            var d = Data(repeating: 0, count: 24)
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
            return d
        }

        // PostkeySmartAccount.execute(recipient, 0.05 ETH, 0x) -> 0xb61d27f6
        var callData = Data([0xb6, 0x1d, 0x27, 0xf6])
        callData.append(abiAddr(recipient))
        callData.append(abiUInt64(50_000_000_000_000_000)) // 0.05 ETH
        callData.append(abiUInt64(96)) // bytes offset
        callData.append(abiUInt64(0))  // empty bytes

        let accountGasLimits = Data(repeating: 0, count: 12) + Data([0x00, 0x01, 0x86, 0xa0])
            + Data(repeating: 0, count: 12) + Data([0x00, 0x03, 0x0d, 0x40])
        let gasFees = Data(repeating: 0, count: 12) + Data([0x00, 0x0f, 0x42, 0x40])
            + Data(repeating: 0, count: 12) + Data([0x3b, 0x9a, 0xca, 0x00])

        // Exact Rust/Worker snake_case PackedUserOperation JSON!
        let snakeOp: [String: Any] = [
            "sender": pocket,
            "nonce": "15",
            "init_code_hex": "0x",
            "call_data_hex": WireEncoding.dataToHex(callData),
            "account_gas_limits_hex": WireEncoding.dataToHex(accountGasLimits),
            "pre_verification_gas": "50000",
            "gas_fees_hex": WireEncoding.dataToHex(gasFees),
            "paymaster_and_data_hex": "0x",
            "signature_hex": "0x",
            "entry_point": SupportedChain.baseSepolia.entryPointV07,
            "chain_id": 84532
        ]
        let snakeBytes = try JSONSerialization.data(withJSONObject: snakeOp)

        let model = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: snakeBytes,
            format: .erc4337PackedUserOp,
            chainId: 84532,
            approvalId: "a_snake",
            quoteId: "q_snake",
            requestCode: "77-SNK-OP1",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "1000000000000",
            agentId: "bot",
            agentName: "Bot",
            statedReason: nil,
            pocketAddress: pocket,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            isLocallyFrozen: false
        )
        XCTAssertEqual(model.guaranteed.spendAmountDisplay, "0.05 ETH")
        XCTAssertEqual(model.guaranteed.nonce, 15)

        let hwOp = try bridge.prepareSmartAccountUserOpForHardwareSigning(
            userOpPayload: snakeBytes,
            chainId: 84532,
            entryPoint: SupportedChain.baseSepolia.entryPointV07,
            displayModel: model,
            pocketAddress: pocket,
            smartAccountFactoryAddress: nil,
            expectedSwapGuardAddress: nil,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            mutedAgents: [],
            rejectionBackoff: [:],
            pendingBroadcasts: [],
            isLocallyFrozen: false
        )
        XCTAssertEqual(hwOp.nonce, 15)

        let r = Data(repeating: 0x22, count: 32)
        var s = Data(repeating: 0x00, count: 32)
        s[31] = 0x09
        let finalizedSnake = try bridge.finalizeP256UserOp(
            unsignedUserOpJson: hwOp.unsignedUserOpJson,
            signature: P256RawSignature(r: r, s: s)
        )

        // Translate Rust snake_case -> standard ERC-4337 v0.7 camelCase bundler RPC object (stripping chain_id & entry_point!)
        let bundlerObj = try Erc4337BundlerRpcTranslator.toBundlerRpcObject(finalizedUserOpJson: finalizedSnake)
        XCTAssertEqual(bundlerObj["sender"] as? String, pocket)
        XCTAssertEqual(bundlerObj["nonce"] as? String, "0xf")
        XCTAssertEqual(bundlerObj["preVerificationGas"] as? String, "0xc350")
        XCTAssertEqual(bundlerObj["initCode"] as? String, "0x")
        XCTAssertEqual(bundlerObj["callData"] as? String, WireEncoding.dataToHex(callData))
        XCTAssertEqual(bundlerObj["accountGasLimits"] as? String, WireEncoding.dataToHex(accountGasLimits))
        XCTAssertEqual(bundlerObj["gasFees"] as? String, WireEncoding.dataToHex(gasFees))
        XCTAssertEqual(bundlerObj["paymasterAndData"] as? String, "0x")
        XCTAssertNotNil(bundlerObj["signature"] as? String)
        XCTAssertNil(bundlerObj["chain_id"])
        XCTAssertNil(bundlerObj["entry_point"])
    }

    func testEoaSwapGuardExecuteGuardedSwapDecodeForErc20AndNativeEth() throws {
        let bridge = DefaultPostkeyCoreBridge()
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let swapGuard = "0x2222222222222222222222222222222222222222"
        let baseSepoliaUsdc = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
        let pinnedRouter = "0x0000000000001fF3684f28c67538d4D072C22734"
        let zeroAddr = "0x0000000000000000000000000000000000000000"

        func abiAddr(_ hex: String) -> Data {
            Data(repeating: 0, count: 12) + WireEncoding.hexToData(hex)!
        }
        func abiUInt64(_ v: UInt64) -> Data {
            var d = Data(repeating: 0, count: 24)
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
            return d
        }
        func rlpEncodeItem(_ bytes: Data) -> Data {
            if bytes.count == 1 && bytes[0] < 0x80 { return bytes }
            if bytes.count <= 55 { return Data([0x80 + UInt8(bytes.count)]) + bytes }
            let lenBytes = withUnsafeBytes(of: UInt64(bytes.count).bigEndian) { Data($0).drop { $0 == 0 } }
            return Data([0xb7 + UInt8(lenBytes.count)]) + lenBytes + bytes
        }
        func rlpEncodeUInt64(_ v: UInt64) -> Data {
            if v == 0 { return Data([0x80]) }
            let b = withUnsafeBytes(of: v.bigEndian) { Data($0).drop { $0 == 0 } }
            return rlpEncodeItem(Data(b))
        }
        func buildEip1559(to: String, value: UInt64, data: Data) -> Data {
            var body = Data()
            body.append(rlpEncodeUInt64(84532))           // chainId
            body.append(rlpEncodeUInt64(4))               // nonce
            body.append(rlpEncodeUInt64(1_000_000))       // maxPriorityFee
            body.append(rlpEncodeUInt64(1_000_000_000))   // maxFeePerGas
            body.append(rlpEncodeUInt64(250_000))         // gasLimit
            body.append(rlpEncodeItem(WireEncoding.hexToData(to)!))
            body.append(rlpEncodeUInt64(value))
            body.append(rlpEncodeItem(data))
            body.append(Data([0xc0]))                     // empty accessList
            let lenBytes = withUnsafeBytes(of: UInt64(body.count).bigEndian) { Data($0).drop { $0 == 0 } }
            return Data([0x02, 0xf7 + UInt8(lenBytes.count)]) + lenBytes + body
        }
        func buildSwapGuardCalldata(tokenIn: String, tokenOut: String, amountIn: UInt64, minGain: UInt64, router: String, allowanceTarget: String) -> Data {
            let deadline = UInt64(Date().timeIntervalSince1970) + 300
            var cd = Data([0x8e, 0xab, 0x91, 0x46]) // SwapGuard.executeGuardedSwap(GuardedSwapParams)
            cd.append(abiUInt64(32)) // tuple offset
            cd.append(abiUInt64(deadline))
            cd.append(abiAddr(tokenIn))
            cd.append(abiAddr(tokenOut))
            cd.append(abiUInt64(amountIn))
            cd.append(abiUInt64(amountIn))
            cd.append(abiUInt64(minGain))
            cd.append(abiAddr(router))
            cd.append(abiAddr(allowanceTarget))
            cd.append(abiUInt64(288)) // routerData offset
            cd.append(abiUInt64(4))   // routerData len
            cd.append(Data([0xde, 0xad, 0xbe, 0xef]) + Data(repeating: 0, count: 28))
            return cd
        }

        // 1. ERC-20 EOA SwapGuard swap (USDC -> ETH, msg.value == 0)
        let erc20SwapTx = buildEip1559(
            to: swapGuard,
            value: 0,
            data: buildSwapGuardCalldata(
                tokenIn: baseSepoliaUsdc,
                tokenOut: zeroAddr,
                amountIn: 50_000_000,
                minGain: 16_000_000_000_000_000,
                router: pinnedRouter,
                allowanceTarget: pinnedRouter
            )
        )
        let erc20Model = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: erc20SwapTx,
            format: .eip1559UnsignedRlp,
            chainId: 84532,
            approvalId: "a_eoa_erc20",
            quoteId: "q_eoa_erc20",
            requestCode: "11-EOA-SWP",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "1000000000000",
            agentId: "bot",
            agentName: "Bot",
            statedReason: nil,
            pocketAddress: pocket,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            isLocallyFrozen: false
        )
        XCTAssertEqual(erc20Model.guaranteed.spendAmountDisplay, "50 USDC")
        XCTAssertEqual(erc20Model.guaranteed.minimumReceiveDisplay, "0.016 ETH")
        XCTAssertEqual(erc20Model.guaranteed.recipientTrust, .ownPocket)
        XCTAssertEqual(erc20Model.guaranteed.nonce, 4)

        // 2. Native ETH EOA SwapGuard swap (ETH -> USDC, msg.value == amountIn, allowanceTarget == 0x0)
        let ethSwapTx = buildEip1559(
            to: swapGuard,
            value: 100_000_000_000_000_000, // 0.1 ETH
            data: buildSwapGuardCalldata(
                tokenIn: zeroAddr,
                tokenOut: baseSepoliaUsdc,
                amountIn: 100_000_000_000_000_000,
                minGain: 295_000_000, // 295 USDC
                router: pinnedRouter,
                allowanceTarget: zeroAddr
            )
        )
        let ethModel = try bridge.decodeAndEvaluateTransaction(
            payloadBytes: ethSwapTx,
            format: .eip1559UnsignedRlp,
            chainId: 84532,
            approvalId: "a_eoa_eth",
            quoteId: "q_eoa_eth",
            requestCode: "22-ETH-SWP",
            sequence: 2,
            expiresAt: Date().addingTimeInterval(60),
            estimatedL1DataFeeWei: "1000000000000",
            agentId: "bot",
            agentName: "Bot",
            statedReason: nil,
            pocketAddress: pocket,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            isLocallyFrozen: false
        )
        XCTAssertEqual(ethModel.guaranteed.spendAmountDisplay, "0.1 ETH")
        XCTAssertEqual(ethModel.guaranteed.minimumReceiveDisplay, "295 USDC")

        // 3. Unpinned router MUST be hard-rejected!
        let badRouterTx = buildEip1559(
            to: swapGuard,
            value: 0,
            data: buildSwapGuardCalldata(
                tokenIn: baseSepoliaUsdc,
                tokenOut: zeroAddr,
                amountIn: 50_000_000,
                minGain: 16_000_000_000_000_000,
                router: "0xdeadbeef00000000000000000000000000000001",
                allowanceTarget: pinnedRouter
            )
        )
        XCTAssertThrowsError(
            try bridge.decodeAndEvaluateTransaction(
                payloadBytes: badRouterTx,
                format: .eip1559UnsignedRlp,
                chainId: 84532,
                approvalId: "a_bad_r",
                quoteId: "q_bad_r",
                requestCode: "99-BAD-RTR",
                sequence: 3,
                expiresAt: Date().addingTimeInterval(60),
                estimatedL1DataFeeWei: "0",
                agentId: "bot",
                agentName: "Bot",
                statedReason: nil,
                pocketAddress: pocket,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                isLocallyFrozen: false
            )
        )

        // 4. Native ETH swap with non-zero allowanceTarget MUST be hard-rejected!
        let badEthAllowanceTx = buildEip1559(
            to: swapGuard,
            value: 100_000_000_000_000_000,
            data: buildSwapGuardCalldata(
                tokenIn: zeroAddr,
                tokenOut: baseSepoliaUsdc,
                amountIn: 100_000_000_000_000_000,
                minGain: 295_000_000,
                router: pinnedRouter,
                allowanceTarget: pinnedRouter
            )
        )
        XCTAssertThrowsError(
            try bridge.decodeAndEvaluateTransaction(
                payloadBytes: badEthAllowanceTx,
                format: .eip1559UnsignedRlp,
                chainId: 84532,
                approvalId: "a_bad_alw",
                quoteId: "q_bad_alw",
                requestCode: "99-BAD-ALW",
                sequence: 4,
                expiresAt: Date().addingTimeInterval(60),
                estimatedL1DataFeeWei: "0",
                agentId: "bot",
                agentName: "Bot",
                statedReason: nil,
                pocketAddress: pocket,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                isLocallyFrozen: false
            )
        )
    }

    func testIndependentVerifierEnforcesSwapSlippageUsdCapsHttpsAndUsdceRegistry() async throws {
        // 1. Canonical registry parity: Base bridged USDC 0xd9aAEc... MUST be "USDC.e" (matching registry/tokens.v1.json)
        let baseUsdce = CanonicalTokenRegistry.bundledV1.asset(
            chainId: 8453,
            contractAddress: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"
        )
        XCTAssertEqual(baseUsdce?.symbol, "USDC.e")

        // 2. HTTPS send-time enforcement on RPC/Bundler & Oracle URLs
        let bridge = DefaultPostkeyCoreBridge()
        let broadcast = DirectBroadcastService(workerClient: WorkerAPIClient(coreBridge: bridge), allowLoopbackHttpInDebug: false)
        XCTAssertThrowsError(try broadcast.validateRpcURL(URL(string: "http://evil-rpc.example.com")!))
        XCTAssertNoThrow(try broadcast.validateRpcURL(URL(string: "https://sepolia.base.org")!))

        let verifier = IndependentVerifierService(allowLoopbackHttpInDebug: false, ethUsdPriceOverride: 3000.0)
        XCTAssertThrowsError(try verifier.validateEndpointURL(URL(string: "http://evil-oracle.example.com")!))

        // 3. Swap with >5% slippage vs independent ETH/USD=$3000 oracle MUST be hard-blocked!
        //    Spending 100 USDC -> fair value is 0.03333 ETH, but minOut is only 0.01 ETH (~70% loss!)
        let usdc = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.asset(byId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e"))
        let eth = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.nativeAsset(chainId: 84532))
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let swapModel = ClearSigningDisplayModel(
            approvalId: "a_slip",
            quoteId: "q_slip",
            requestCode: "44-SLP-BLK",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            guaranteed: GuaranteedConstraintsSection(
                chainId: 84532,
                chainName: "Base Sepolia",
                intent: .exactInputSwap(
                    chainId: 84532,
                    assetIn: usdc,
                    assetOut: eth,
                    amountInAtomic: "100000000", // 100 USDC
                    amountInFormatted: "100 USDC",
                    minimumOutAtomic: "10000000000000000", // 0.01 ETH (fair ~0.0333 ETH!)
                    minimumOutFormatted: "0.01 ETH",
                    recipient: pocket,
                    deadline: Date().addingTimeInterval(300),
                    adapter: .swapGuardZeroExV2,
                    maxTotalFeeNativeAtomic: "1000000000000000",
                    maxTotalFeeNativeFormatted: "0.001 ETH"
                ),
                spendAssetLabel: usdc.disambiguatedBadge,
                spendAmountDisplay: "100 USDC",
                spendAmountAtomic: "100000000",
                recipientAddressChecksummed: pocket,
                recipientTrust: .ownPocket,
                minimumReceiveAssetLabel: eth.disambiguatedBadge,
                minimumReceiveDisplay: "0.01 ETH",
                onChainDeadline: Date().addingTimeInterval(300),
                swapAdapterLabel: ApprovedSwapAdapter.swapGuardZeroExV2.displayName,
                maxTotalFeeNativeDisplay: "0.001 ETH",
                maxTotalFeeNativeAtomic: "1000000000000000",
                l2GasFeeNativeDisplay: "0.001 ETH",
                estimatedL1DataFeeNativeDisplay: "0 ETH",
                estimatedL1DataFeeWeiAtomic: "0",
                maxTotalFeeUsdEstimate: nil,
                unsignedPayloadSha256: "0x00",
                nonce: 1
            ),
            estimated: EstimatedOutcomeSection(
                simulationStatus: "pending",
                simulationBlockHash: nil,
                balanceDiffs: [],
                independentPriceCheckSummary: nil,
                estimatedSpendUsd: nil,
                spendUsdMicros: nil,
                maxFeeUsdMicros: nil,
                oracleExpectedOutAtomic: nil,
                warnings: [],
                antiPoisoningMatch: nil,
                counterpartyIsContract: nil,
                counterpartyVerified: nil
            ),
            untrustedContext: UntrustedAgentContextSection(
                clientId: "bot",
                sanitizedAgentName: "Bot",
                sanitizedStatedReason: nil,
                createdAt: Date()
            ),
            policyDecision: .allow,
            verifiedUnsignedPayload: Data(),
            executionPayloadFormat: .erc4337PackedUserOp
        )

        let badSecondaryPrefs = RpcPreferences(
            customSecondaryRpcByChain: [84532: URL(string: "http://127.0.0.1:1")!]
        ) // forces fast offline secondary RPC fallback
        let verifiedSlip = await verifier.independentlyVerify(
            model: swapModel,
            rpcPrefs: badSecondaryPrefs,
            spendLimits: .default,
            spendHistory: []
        )
        XCTAssertTrue(verifiedSlip.policyDecision.isBlocked)
        XCTAssertTrue(verifiedSlip.estimated.warnings.contains(.priceSlippageExceeded))
        XCTAssertEqual(verifiedSlip.estimated.spendUsdMicros, "100000000")
        XCTAssertNotNil(verifiedSlip.estimated.oracleExpectedOutAtomic)

        // 4. Rolling 24h USD cap violation MUST hard-block!
        let priorSpend = SpendHistoryEntry(
            approvalId: "a_prior",
            assetId: usdc.assetId,
            amountAtomic: "450000000",
            usdEstimate: "450.00",
            timestamp: Date()
        )
        let fairSwapModel = ClearSigningDisplayModel(
            approvalId: "a_cap",
            quoteId: "q_cap",
            requestCode: "44-CAP-BLK",
            sequence: 2,
            expiresAt: Date().addingTimeInterval(60),
            guaranteed: GuaranteedConstraintsSection(
                chainId: 84532,
                chainName: "Base Sepolia",
                intent: .erc20Transfer(
                    chainId: 84532,
                    asset: usdc,
                    recipient: pocket,
                    amountAtomic: "100000000", // 100 USDC + 450 prior = $550 > $500 cap!
                    amountFormatted: "100 USDC",
                    maxTotalFeeNativeAtomic: "1000000000000000",
                    maxTotalFeeNativeFormatted: "0.001 ETH"
                ),
                spendAssetLabel: usdc.disambiguatedBadge,
                spendAmountDisplay: "100 USDC",
                spendAmountAtomic: "100000000",
                recipientAddressChecksummed: pocket,
                recipientTrust: .ownPocket,
                minimumReceiveAssetLabel: nil,
                minimumReceiveDisplay: nil,
                onChainDeadline: nil,
                swapAdapterLabel: nil,
                maxTotalFeeNativeDisplay: "0.001 ETH",
                maxTotalFeeNativeAtomic: "1000000000000000",
                l2GasFeeNativeDisplay: "0.001 ETH",
                estimatedL1DataFeeNativeDisplay: "0 ETH",
                estimatedL1DataFeeWeiAtomic: "0",
                maxTotalFeeUsdEstimate: nil,
                unsignedPayloadSha256: "0x00",
                nonce: 2
            ),
            estimated: swapModel.estimated,
            untrustedContext: swapModel.untrustedContext,
            policyDecision: .allow,
            verifiedUnsignedPayload: Data(),
            executionPayloadFormat: .eip1559UnsignedRlp
        )
        let verifiedCap = await verifier.independentlyVerify(
            model: fairSwapModel,
            rpcPrefs: badSecondaryPrefs,
            spendLimits: .default,
            spendHistory: [priorSpend]
        )
        XCTAssertTrue(verifiedCap.policyDecision.isBlocked)
    }

    @MainActor
    func testRequoteRejectsIncreasedMaxFeeOrChangedSwapAdapter() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let bridge = DefaultPostkeyCoreBridge()
        let container = AppContainer(
            coreBridge: bridge,
            policyStore: LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json")),
            nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
        )

        let usdc = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.asset(byId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e"))
        let eth = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.nativeAsset(chainId: 84532))
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"

        func makeSwap(maxFeeWei: String, adapterLabel: String) -> ClearSigningDisplayModel {
            ClearSigningDisplayModel(
                approvalId: "a_req",
                quoteId: "q_req",
                requestCode: "11-REQ-TST",
                sequence: 1,
                expiresAt: Date().addingTimeInterval(60),
                guaranteed: GuaranteedConstraintsSection(
                    chainId: 84532,
                    chainName: "Base Sepolia",
                    intent: .exactInputSwap(
                        chainId: 84532,
                        assetIn: usdc,
                        assetOut: eth,
                        amountInAtomic: "50000000",
                        amountInFormatted: "50 USDC",
                        minimumOutAtomic: "16000000000000000",
                        minimumOutFormatted: "0.016 ETH",
                        recipient: pocket,
                        deadline: Date().addingTimeInterval(300),
                        adapter: .swapGuardZeroExV2,
                        maxTotalFeeNativeAtomic: maxFeeWei,
                        maxTotalFeeNativeFormatted: "0.001 ETH"
                    ),
                    spendAssetLabel: usdc.disambiguatedBadge,
                    spendAmountDisplay: "50 USDC",
                    spendAmountAtomic: "50000000",
                    recipientAddressChecksummed: pocket,
                    recipientTrust: .ownPocket,
                    minimumReceiveAssetLabel: eth.disambiguatedBadge,
                    minimumReceiveDisplay: "0.016 ETH",
                    onChainDeadline: Date().addingTimeInterval(300),
                    swapAdapterLabel: adapterLabel,
                    maxTotalFeeNativeDisplay: "0.001 ETH",
                    maxTotalFeeNativeAtomic: maxFeeWei,
                    l2GasFeeNativeDisplay: "0.001 ETH",
                    estimatedL1DataFeeNativeDisplay: "0 ETH",
                    estimatedL1DataFeeWeiAtomic: "0",
                    maxTotalFeeUsdEstimate: nil,
                    unsignedPayloadSha256: "0x00",
                    nonce: 1
                ),
                estimated: EstimatedOutcomeSection(
                    simulationStatus: "ok",
                    simulationBlockHash: nil,
                    balanceDiffs: [],
                    independentPriceCheckSummary: nil,
                    estimatedSpendUsd: "50.00",
                    spendUsdMicros: "50000000",
                    maxFeeUsdMicros: "3000000",
                    oracleExpectedOutAtomic: "16666666666666666",
                    warnings: [],
                    antiPoisoningMatch: nil,
                    counterpartyIsContract: nil,
                    counterpartyVerified: nil
                ),
                untrustedContext: UntrustedAgentContextSection(
                    clientId: "bot",
                    sanitizedAgentName: "Bot",
                    sanitizedStatedReason: nil,
                    createdAt: Date()
                ),
                policyDecision: .allow,
                verifiedUnsignedPayload: Data(),
                executionPayloadFormat: .erc4337PackedUserOp
            )
        }

        let orig = makeSwap(maxFeeWei: "1000000000000000", adapterLabel: "SwapGuard (EIP-1153) + 0x v2")
        let sameOrLowerFee = makeSwap(maxFeeWei: "900000000000000", adapterLabel: "SwapGuard (EIP-1153) + 0x v2")
        let higherFee = makeSwap(maxFeeWei: "2000000000000000", adapterLabel: "SwapGuard (EIP-1153) + 0x v2")
        let mutatedAdapter = makeSwap(maxFeeWei: "1000000000000000", adapterLabel: "Malicious Router")

        XCTAssertNoThrow(try container.assertRequotePreservesReviewedConstraints(original: orig, refreshed: sameOrLowerFee))
        XCTAssertThrowsError(try container.assertRequotePreservesReviewedConstraints(original: orig, refreshed: higherFee))
        XCTAssertThrowsError(try container.assertRequotePreservesReviewedConstraints(original: orig, refreshed: mutatedAdapter))
    }

    // MARK: - Audit Round 3 (#73) Regression Tests

    @MainActor
    func testVerifyAndValidateRequoteReRunsIndependentVerifierAndBlocksSlippageOrUsdCap() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let bridge = DefaultPostkeyCoreBridge()
        let policyStore = LocalPolicyStore(storageURL: tempDir.appendingPathComponent("p.json"))
        policyStore.updateRpcPreferences(
            RpcPreferences(customSecondaryRpcByChain: [84532: URL(string: "http://127.0.0.1:1")!])
        )
        let container = AppContainer(
            coreBridge: bridge,
            policyStore: policyStore,
            nonceTracker: NonceTrackerStore(storageURL: tempDir.appendingPathComponent("n.json"))
        )

        let usdc = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.asset(byId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e"))
        let eth = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.nativeAsset(chainId: 84532))
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"

        func makeDecodedSwap(amountUsdcAtomic: String, minOutWei: String) -> ClearSigningDisplayModel {
            ClearSigningDisplayModel(
                approvalId: "a_req_v",
                quoteId: "q_req_v",
                requestCode: "11-REQ-VER",
                sequence: 1,
                expiresAt: Date().addingTimeInterval(60),
                guaranteed: GuaranteedConstraintsSection(
                    chainId: 84532,
                    chainName: "Base Sepolia",
                    intent: .exactInputSwap(
                        chainId: 84532,
                        assetIn: usdc,
                        assetOut: eth,
                        amountInAtomic: amountUsdcAtomic,
                        amountInFormatted: "\(WireEncoding.formatAtomicDecimal(amountUsdcAtomic, decimals: 6)) USDC",
                        minimumOutAtomic: minOutWei,
                        minimumOutFormatted: "\(WireEncoding.formatAtomicDecimal(minOutWei, decimals: 18)) ETH",
                        recipient: pocket,
                        deadline: Date().addingTimeInterval(300),
                        adapter: .swapGuardZeroExV2,
                        maxTotalFeeNativeAtomic: "1000000000000000",
                        maxTotalFeeNativeFormatted: "0.001 ETH"
                    ),
                    spendAssetLabel: usdc.disambiguatedBadge,
                    spendAmountDisplay: "\(WireEncoding.formatAtomicDecimal(amountUsdcAtomic, decimals: 6)) USDC",
                    spendAmountAtomic: amountUsdcAtomic,
                    recipientAddressChecksummed: pocket,
                    recipientTrust: .ownPocket,
                    minimumReceiveAssetLabel: eth.disambiguatedBadge,
                    minimumReceiveDisplay: "\(WireEncoding.formatAtomicDecimal(minOutWei, decimals: 18)) ETH",
                    onChainDeadline: Date().addingTimeInterval(300),
                    swapAdapterLabel: ApprovedSwapAdapter.swapGuardZeroExV2.displayName,
                    maxTotalFeeNativeDisplay: "0.001 ETH",
                    maxTotalFeeNativeAtomic: "1000000000000000",
                    l2GasFeeNativeDisplay: "0.001 ETH",
                    estimatedL1DataFeeNativeDisplay: "0 ETH",
                    estimatedL1DataFeeWeiAtomic: "0",
                    maxTotalFeeUsdEstimate: nil,
                    unsignedPayloadSha256: "0x00",
                    nonce: 1
                ),
                estimated: EstimatedOutcomeSection(
                    simulationStatus: "decoded",
                    simulationBlockHash: nil,
                    balanceDiffs: [],
                    independentPriceCheckSummary: nil,
                    estimatedSpendUsd: nil,
                    spendUsdMicros: nil,
                    maxFeeUsdMicros: nil,
                    oracleExpectedOutAtomic: nil,
                    warnings: [],
                    antiPoisoningMatch: nil,
                    counterpartyIsContract: nil,
                    counterpartyVerified: nil
                ),
                untrustedContext: UntrustedAgentContextSection(
                    clientId: "bot",
                    sanitizedAgentName: "Bot",
                    sanitizedStatedReason: nil,
                    createdAt: Date()
                ),
                policyDecision: .allow,
                verifiedUnsignedPayload: Data(),
                executionPayloadFormat: .erc4337PackedUserOp
            )
        }

        // 1. Fair requote (50 USDC -> >= 0.016 ETH at $3000/ETH) populates USD/oracle fields cleanly!
        let orig = makeDecodedSwap(amountUsdcAtomic: "50000000", minOutWei: "16000000000000000")
        let refreshedFair = makeDecodedSwap(amountUsdcAtomic: "50000000", minOutWei: "16000000000000000")
        let fairVerifier = IndependentVerifierService(ethUsdPriceOverride: 3000.0)
        let verified = try await container.verifyAndValidateRequote(
            original: orig,
            refreshedDecoded: refreshedFair,
            verifierOverride: fairVerifier
        )
        XCTAssertEqual(verified.estimated.spendUsdMicros, "50000000")
        XCTAssertEqual(verified.estimated.estimatedSpendUsd, "50.00")
        XCTAssertNotNil(verified.estimated.oracleExpectedOutAtomic)

        // 2. If spot ETH drops to $2000 (making 50 USDC worth 0.025 ETH while minOut stays 0.016 ETH -> >5% slippage!),
        //    verifyAndValidateRequote MUST hard-block even though constraints didn't mutate!
        let crashVerifier = IndependentVerifierService(ethUsdPriceOverride: 2000.0)
        do {
            _ = try await container.verifyAndValidateRequote(
                original: orig,
                refreshedDecoded: refreshedFair,
                verifierOverride: crashVerifier
            )
            XCTFail("Expected verifyAndValidateRequote to hard-block excessive slippage vs updated oracle")
        } catch let err as CoreBridgeError {
            if case .policyHardBlocked = err {
                // Expected!
            } else {
                XCTFail("Unexpected CoreBridgeError: \(err)")
            }
        }
    }

    func testPinnedSwapGuardPersistedPerChainAndEnforcedOnSwaps() throws {
        // 1. Backwards-compatible RpcPreferences decode (without swapGuardByChain) + round-trip with swapGuardByChain
        let legacyJson = #"{"customPrimaryRpcByChain":[],"customSecondaryRpcByChain":[],"customBundlerByChain":[]}"#
        let decodedLegacy = try JSONDecoder().decode(RpcPreferences.self, from: Data(legacyJson.utf8))
        XCTAssertTrue(decodedLegacy.swapGuardByChain.isEmpty)

        let pinnedGuard = "0x2222222222222222222222222222222222222222"
        let prefs = RpcPreferences(swapGuardByChain: [84532: pinnedGuard])
        let encoded = try JSONEncoder().encode(prefs)
        let roundTripped = try JSONDecoder().decode(RpcPreferences.self, from: encoded)
        XCTAssertEqual(roundTripped.swapGuardAddress(for: 84532), pinnedGuard)

        // 2. CorePolicyEngine enforces expectedSwapGuardAddress on EOA swaps
        let bridge = DefaultPostkeyCoreBridge()
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let baseSepoliaUsdc = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
        let pinnedRouter = "0x0000000000001fF3684f28c67538d4D072C22734"
        let zeroAddr = "0x0000000000000000000000000000000000000000"

        func abiAddr(_ hex: String) -> Data { Data(repeating: 0, count: 12) + WireEncoding.hexToData(hex)! }
        func abiUInt64(_ v: UInt64) -> Data {
            var d = Data(repeating: 0, count: 24)
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
            return d
        }
        func rlpItem(_ bytes: Data) -> Data {
            if bytes.count == 1 && bytes[0] < 0x80 { return bytes }
            if bytes.count <= 55 { return Data([0x80 + UInt8(bytes.count)]) + bytes }
            let lb = withUnsafeBytes(of: UInt64(bytes.count).bigEndian) { Data($0).drop { $0 == 0 } }
            return Data([0xb7 + UInt8(lb.count)]) + lb + bytes
        }
        func rlpUInt(_ v: UInt64) -> Data {
            if v == 0 { return Data([0x80]) }
            return rlpItem(Data(withUnsafeBytes(of: v.bigEndian) { Data($0).drop { $0 == 0 } }))
        }
        let deadline = UInt64(Date().timeIntervalSince1970) + 300
        var cd = Data([0x8e, 0xab, 0x91, 0x46])
        cd.append(abiUInt64(32))
        cd.append(abiUInt64(deadline))
        cd.append(abiAddr(baseSepoliaUsdc))
        cd.append(abiAddr(zeroAddr))
        cd.append(abiUInt64(10_000_000))
        cd.append(abiUInt64(10_000_000))
        cd.append(abiUInt64(3_000_000_000_000_000))
        cd.append(abiAddr(pinnedRouter))
        cd.append(abiAddr(pinnedRouter))
        cd.append(abiUInt64(288))
        cd.append(abiUInt64(4))
        cd.append(Data([0x12, 0x34, 0x56, 0x78]) + Data(repeating: 0, count: 28))

        var body = Data()
        body.append(rlpUInt(84532))
        body.append(rlpUInt(1))
        body.append(rlpUInt(1_000_000))
        body.append(rlpUInt(1_000_000_000))
        body.append(rlpUInt(250_000))
        body.append(rlpItem(WireEncoding.hexToData(pinnedGuard)!))
        body.append(rlpUInt(0))
        body.append(rlpItem(cd))
        body.append(Data([0xc0]))
        let lb = withUnsafeBytes(of: UInt64(body.count).bigEndian) { Data($0).drop { $0 == 0 } }
        let txBytes = Data([0x02, 0xf7 + UInt8(lb.count)]) + lb + body

        // Matching pinned SwapGuard succeeds
        XCTAssertNoThrow(
            try bridge.decodeAndEvaluateTransaction(
                payloadBytes: txBytes,
                format: .eip1559UnsignedRlp,
                chainId: 84532,
                approvalId: "a_g1",
                quoteId: "q_g1",
                requestCode: "11-GRD-OK1",
                sequence: 1,
                expiresAt: Date().addingTimeInterval(60),
                estimatedL1DataFeeWei: "0",
                agentId: "bot",
                agentName: "Bot",
                statedReason: nil,
                pocketAddress: pocket,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                mutedAgents: [],
                rejectionBackoff: [:],
                smartAccountFactoryAddress: nil,
                expectedSwapGuardAddress: pinnedGuard,
                isLocallyFrozen: false
            )
        )

        // Mismatched pinned SwapGuard MUST be hard-rejected!
        XCTAssertThrowsError(
            try bridge.decodeAndEvaluateTransaction(
                payloadBytes: txBytes,
                format: .eip1559UnsignedRlp,
                chainId: 84532,
                approvalId: "a_g2",
                quoteId: "q_g2",
                requestCode: "11-GRD-BAD",
                sequence: 2,
                expiresAt: Date().addingTimeInterval(60),
                estimatedL1DataFeeWei: "0",
                agentId: "bot",
                agentName: "Bot",
                statedReason: nil,
                pocketAddress: pocket,
                addressBook: [],
                externalVaultAddress: nil,
                outboundHistory: [],
                spendLimits: .default,
                spendHistory: [],
                mutedAgents: [],
                rejectionBackoff: [:],
                smartAccountFactoryAddress: nil,
                expectedSwapGuardAddress: "0x7777777777777777777777777777777777777777",
                isLocallyFrozen: false
            )
        )
    }

    func testHumanDoubleToAtomicDecimalStringNeverOverflowsUInt64ForLargeEthOutputs() async throws {
        // 25.5 ETH = 25_500_000_000_000_000_000 wei > UInt64.max (18_446_744_073_709_551_615)!
        XCTAssertEqual(
            IndependentVerifierService.humanDoubleToAtomicDecimalString(25.5, decimals: 18),
            "25500000000000000000"
        )
        XCTAssertEqual(
            IndependentVerifierService.humanDoubleToAtomicDecimalString(1000.0, decimals: 18),
            "1000000000000000000000"
        )
        XCTAssertEqual(
            IndependentVerifierService.humanDoubleToAtomicDecimalString(0.0, decimals: 18),
            "0"
        )
        XCTAssertNil(IndependentVerifierService.humanDoubleToAtomicDecimalString(-1.0, decimals: 18))
        XCTAssertNil(IndependentVerifierService.humanDoubleToAtomicDecimalString(.infinity, decimals: 18))

        // Full IndependentVerifierService evaluation on 100,000 USDC -> 33 ETH @ $3000/ETH MUST NOT crash!
        let usdc = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.asset(byId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e"))
        let eth = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.nativeAsset(chainId: 84532))
        let pocket = "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        let bigSwap = ClearSigningDisplayModel(
            approvalId: "a_whale",
            quoteId: "q_whale",
            requestCode: "99-BIG-ETH",
            sequence: 1,
            expiresAt: Date().addingTimeInterval(60),
            guaranteed: GuaranteedConstraintsSection(
                chainId: 84532,
                chainName: "Base Sepolia",
                intent: .exactInputSwap(
                    chainId: 84532,
                    assetIn: usdc,
                    assetOut: eth,
                    amountInAtomic: "100000000000", // 100,000 USDC
                    amountInFormatted: "100000 USDC",
                    minimumOutAtomic: "33000000000000000000", // 33 ETH (> UInt64.max!)
                    minimumOutFormatted: "33 ETH",
                    recipient: pocket,
                    deadline: Date().addingTimeInterval(300),
                    adapter: .swapGuardZeroExV2,
                    maxTotalFeeNativeAtomic: "1000000000000000",
                    maxTotalFeeNativeFormatted: "0.001 ETH"
                ),
                spendAssetLabel: usdc.disambiguatedBadge,
                spendAmountDisplay: "100000 USDC",
                spendAmountAtomic: "100000000000",
                recipientAddressChecksummed: pocket,
                recipientTrust: .ownPocket,
                minimumReceiveAssetLabel: eth.disambiguatedBadge,
                minimumReceiveDisplay: "33 ETH",
                onChainDeadline: Date().addingTimeInterval(300),
                swapAdapterLabel: ApprovedSwapAdapter.swapGuardZeroExV2.displayName,
                maxTotalFeeNativeDisplay: "0.001 ETH",
                maxTotalFeeNativeAtomic: "1000000000000000",
                l2GasFeeNativeDisplay: "0.001 ETH",
                estimatedL1DataFeeNativeDisplay: "0 ETH",
                estimatedL1DataFeeWeiAtomic: "0",
                maxTotalFeeUsdEstimate: nil,
                unsignedPayloadSha256: "0x00",
                nonce: 1
            ),
            estimated: EstimatedOutcomeSection(
                simulationStatus: "pending",
                simulationBlockHash: nil,
                balanceDiffs: [],
                independentPriceCheckSummary: nil,
                estimatedSpendUsd: nil,
                spendUsdMicros: nil,
                maxFeeUsdMicros: nil,
                oracleExpectedOutAtomic: nil,
                warnings: [],
                antiPoisoningMatch: nil,
                counterpartyIsContract: nil,
                counterpartyVerified: nil
            ),
            untrustedContext: UntrustedAgentContextSection(
                clientId: "bot",
                sanitizedAgentName: "Bot",
                sanitizedStatedReason: nil,
                createdAt: Date()
            ),
            policyDecision: .allow,
            verifiedUnsignedPayload: Data(),
            executionPayloadFormat: .erc4337PackedUserOp
        )
        let verifier = IndependentVerifierService(ethUsdPriceOverride: 3000.0)
        var highCap = CumulativeSpendLimit.default
        highCap.rolling24hUsdCap = "200000.00"
        let verified = await verifier.independentlyVerify(
            model: bigSwap,
            rpcPrefs: RpcPreferences(customSecondaryRpcByChain: [84532: URL(string: "http://127.0.0.1:1")!]),
            spendLimits: highCap,
            spendHistory: []
        )
        XCTAssertFalse(verified.policyDecision.isBlocked)
        XCTAssertFalse(verified.estimated.warnings.contains(.priceSlippageExceeded))
        XCTAssertTrue((verified.estimated.oracleExpectedOutAtomic ?? "").hasPrefix("333333"))
    }
}
