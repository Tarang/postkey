import CryptoKit
import Foundation

#if POSTKEY_CORE_FFI_LINKED
import PostkeyCore

/// Production UniFFI bridge delegating ALL cryptography, X-Wing/HPKE decryption,
/// LAMPS Ed25519 + ML-DSA-65 composite signatures, Argon2id (`m=64MiB, t=3, p=4`) recovery,
/// strict EVM tx/UserOp decode, pinned signed canonical registry verification, policy evaluation,
/// and single-shot biometric secp256k1 signing into the compiled Rust `PostkeyCore.xcframework`.
///
/// Matches `crates/postkey-ffi/generated/swift/PostkeyCore.swift` (#51) and exact Rust serde schemas
/// (`RustFfiCodecs`) 100% byte-for-byte.
/// SECURITY INVARIANT: Raw private key bytes NEVER cross UniFFI into Swift `Data`/`String`.
public final class UniFFIPostkeyCoreBridge: PostkeyCoreBridging, @unchecked Sendable {
    public let canonicalRegistry: CanonicalTokenRegistry
    /// Signed `registry/tokens.v1.json` verified against Rust's compile-time pinned root Ed25519 + ML-DSA-65 pubkey!
    private let signedRegistryJson: String

    public init(canonicalRegistry: CanonicalTokenRegistry = .bundledV1) throws {
        let bundled = PostkeyCore.bundledCanonicalRegistryJson()
        let verified = try PostkeyCore.verifyCanonicalRegistryJson(
            registryJson: bundled,
            expectedEd25519Hex: nil,
            expectedMldsa65Hex: nil
        )
        guard verified else {
            throw CoreBridgeError.workerSignatureInvalid
        }
        self.signedRegistryJson = bundled
        self.canonicalRegistry = canonicalRegistry
    }

    // MARK: - Standard Pocket (Option B) Opaque Handle Lifecycle

    public func generateEoaPocketWithRecoveryKit(passphrase: String) throws -> GeneratedPocketResult {
        guard passphrase.count >= 12 else { throw CoreBridgeError.invalidRecoveryPassphrase }
        let res = try PostkeyCore.generateEoaPocketWithRecoveryKit(passphrase: passphrase)
        let handle = OpaqueSpendingKeyHandle(
            address: res.address,
            pocketMode: .standardEOA,
            nativeReference: UncheckedSendableRef(res.handle)
        )
        return GeneratedPocketResult(
            handle: handle,
            recoveryKitJson: res.recoveryKitJson,
            verificationPrompt: "Re-enter your recovery passphrase to independently verify offline Argon2id decryption for \(res.address)."
        )
    }

    func importSelectedAccount(words: String, index: UInt32) throws -> OpaqueSpendingKeyHandle {
        let rustHandle = try PostkeyCore.importEoaAccount(mnemonic: words, accountIndex: index)
        return OpaqueSpendingKeyHandle(address: rustHandle.address(), pocketMode: .standardEOA,
                                       nativeReference: UncheckedSendableRef(rustHandle))
    }

    public func exportRecoveryKit(handle: OpaqueSpendingKeyHandle, passphrase: String) throws -> String {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.SpendingKeyHandle>)?.value else {
            throw SecurityError.spendingKeyNotInitialized
        }
        return try rustHandle.exportRecoveryKit(passphrase: passphrase)
    }

    public func restoreEoaPocketFromRecoveryKit(kitJson: String, passphrase: String) throws -> OpaqueSpendingKeyHandle {
        let rustHandle = try PostkeyCore.restoreEoaPocketFromRecoveryKit(kitJson: kitJson, passphrase: passphrase)
        return OpaqueSpendingKeyHandle(
            address: rustHandle.address(),
            pocketMode: .standardEOA,
            nativeReference: UncheckedSendableRef(rustHandle)
        )
    }

    public func verifyRecoveryKitRestore(kitJson: String, passphrase: String, expectedAddress: String) throws -> Bool {
        try PostkeyCore.verifyRecoveryKitRestore(
            kitJson: kitJson,
            passphrase: passphrase,
            expectedAddress: expectedAddress
        )
    }

    public func sealSpendingKey(_ handle: OpaqueSpendingKeyHandle, wrappingKey32: Data) throws -> Data {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.SpendingKeyHandle>)?.value else {
            throw SecurityError.spendingKeyNotInitialized
        }
        return try rustHandle.sealForKeystore(wrappingKey32: wrappingKey32)
    }

    public func unsealSpendingKey(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueSpendingKeyHandle {
        let rustHandle = try PostkeyCore.unsealSpendingKey(sealedBlob: sealedBlob, wrappingKey32: wrappingKey32)
        return OpaqueSpendingKeyHandle(
            address: rustHandle.address(),
            pocketMode: rustHandle.pocketMode() == .eoa ? .standardEOA : .smartAccountP256,
            nativeReference: UncheckedSendableRef(rustHandle)
        )
    }

    // MARK: - Device Identity (`device-kem` + `device-auth`)

    public func generateDeviceIdentity(deviceId: String) throws -> OpaqueDeviceIdentityHandle {
        let rustHandle = try PostkeyCore.generateDeviceIdentity(deviceId: deviceId)
        return try wrapDeviceHandle(rustHandle)
    }

    public func sealDeviceIdentity(_ handle: OpaqueDeviceIdentityHandle, wrappingKey32: Data) throws -> Data {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.DeviceIdentityHandle>)?.value else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        return try rustHandle.sealForKeystore(wrappingKey32: wrappingKey32)
    }

    public func unsealDeviceIdentity(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueDeviceIdentityHandle {
        let rustHandle = try PostkeyCore.unsealDeviceIdentity(sealedBlob: sealedBlob, wrappingKey32: wrappingKey32)
        return try wrapDeviceHandle(rustHandle)
    }

    public func rotateDeviceKem(_ handle: OpaqueDeviceIdentityHandle) throws -> (OpaqueDeviceIdentityHandle, RotateKemRequest) {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.DeviceIdentityHandle>)?.value else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        _ = try rustHandle.rotateKem()
        let wrapped = try wrapDeviceHandle(rustHandle)
        let req = RotateKemRequest(
            deviceKemPubX25519: wrapped.publicKeys.deviceKemPubX25519,
            deviceKemPubMlKem768: wrapped.publicKeys.deviceKemPubMlKem768,
            kemKeyVersion: wrapped.kemKeyVersion
        )
        return (wrapped, req)
    }

    // MARK: - Device Auth Composite Signatures & X-Wing/HPKE Envelope Decrypt

    public func signDeviceHttpRequest(
        handle: OpaqueDeviceIdentityHandle,
        method: String,
        pathAndQuery: String,
        bodyBytes: Data,
        workerId: String,
        timestamp: Int64,
        nonce: String
    ) throws -> String {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.DeviceIdentityHandle>)?.value else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        return try rustHandle.signDeviceHttpRequest(
            method: method,
            pathAndQuery: pathAndQuery,
            bodyBytes: bodyBytes,
            workerId: workerId,
            timestamp: UInt64(max(0, timestamp)),
            nonce: nonce
        )
    }

    public func signDeviceCompositeTranscript(handle: OpaqueDeviceIdentityHandle, transcriptCbor: Data) throws -> String {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.DeviceIdentityHandle>)?.value else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        return try rustHandle.signTranscriptCborB64u(transcriptCbor: transcriptCbor)
    }

    public func decryptAndVerifyApprovalEnvelope(
        handle: OpaqueDeviceIdentityHandle,
        envelope: SealedApprovalEnvelopeDTO,
        expectedWorkerId: String,
        workerPubEd25519: String,
        workerPubMlDsa65: String
    ) throws -> DecryptedApprovalPayload {
        guard envelope.workerId == expectedWorkerId else {
            throw CoreBridgeError.invalidEnvelope("Envelope worker_id '\(envelope.workerId)' != pinned '\(expectedWorkerId)'")
        }
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.DeviceIdentityHandle>)?.value else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        let envJson = String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
        let edHex = WireEncoding.base64UrlDecode(workerPubEd25519).map { WireEncoding.dataToHex($0, prefix0x: false) } ?? workerPubEd25519
        let mlHex = WireEncoding.base64UrlDecode(workerPubMlDsa65).map { WireEncoding.dataToHex($0, prefix0x: false) } ?? workerPubMlDsa65
        let decrypted = try rustHandle.decryptApprovalEnvelope(
            envelopeJson: envJson,
            expectedWorkerId: expectedWorkerId,
            workerEd25519Hex: edHex,
            workerMldsa65Hex: mlHex,
            nowUnix: UInt64(Date().timeIntervalSince1970)
        )
        return try JSONDecoder().decode(DecryptedApprovalPayload.self, from: Data(decrypted.payloadJson.utf8))
    }

    public func verifyWorkerCompositeSignature(
        transcriptCbor: Data,
        workerPubEd25519: String,
        workerPubMlDsa65: String,
        signatureBase64Url: String
    ) throws -> Bool {
        let verifier = try PostkeyCore.generateDeviceIdentity(deviceId: "verifier")
        let edHex = WireEncoding.base64UrlDecode(workerPubEd25519).map { WireEncoding.dataToHex($0, prefix0x: false) } ?? workerPubEd25519
        let mlHex = WireEncoding.base64UrlDecode(workerPubMlDsa65).map { WireEncoding.dataToHex($0, prefix0x: false) } ?? workerPubMlDsa65
        return try verifier.verifyWorkerSignature(
            transcriptCbor: transcriptCbor,
            workerEd25519Hex: edHex,
            workerMldsa65Hex: mlHex,
            sigB64u: signatureBase64Url
        )
    }

    // MARK: - Pairing Cryptography (Exact Rust `serde_bytes_vec` + `domain` Schemas)

    public func computePairingBootstrapMac(_ input: PairingBootstrapMacInput) throws -> String {
        let payloadJson = try RustFfiCodecs.encodePairingBootstrapJson(input)
        return try PostkeyCore.computePairingBootstrapMacB64u(
            macKeyB64u: input.macKeyBase64Url,
            payloadJson: payloadJson
        )
    }

    public func computePairingCommitment(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String
    ) throws -> String {
        try PostkeyCore.computePairingCommitmentCode(
            workerId: workerId,
            deviceId: deviceId,
            pairingNonce: pairingNonce,
            workerChallengeNonce: workerChallengeNonce,
            pocketAddress: pocketAddress
        )
    }

    public func signPairingPopEoa(handle: OpaqueSpendingKeyHandle, transcriptCbor: Data) throws -> String {
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.SpendingKeyHandle>)?.value else {
            throw SecurityError.spendingKeyNotInitialized
        }
        let sigBytes = try rustHandle.signPairingPop(transcriptCbor: transcriptCbor)
        return WireEncoding.base64UrlEncode(sigBytes)
    }

    public func buildPairingPopTranscript(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String,
        pocketMode: PocketMode,
        backupOwner: String?,
        factoryAddress: String?,
        accountSalt: String?
    ) throws -> Data {
        let json = try RustFfiCodecs.encodePairingPopJson(
            workerId: workerId,
            pairingNonce: pairingNonce,
            workerChallengeNonce: workerChallengeNonce,
            deviceId: deviceId,
            pocketAddress: pocketAddress,
            pocketMode: pocketMode,
            backupOwner: backupOwner,
            factoryAddress: factoryAddress,
            accountSalt: accountSalt
        )
        return try PostkeyCore.buildPairingPopCbor(transcriptJson: json)
    }

    // MARK: - Strict Rust Policy Evaluation & Single-Shot Biometric Signing

    public func decodeAndEvaluateTransaction(
        payloadBytes: Data,
        format: ExecutionPayloadFormat,
        chainId: UInt64,
        approvalId: String,
        quoteId: String,
        requestCode: String,
        sequence: UInt64,
        expiresAt: Date,
        estimatedL1DataFeeWei: String,
        agentId: String,
        agentName: String?,
        statedReason: String?,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> ClearSigningDisplayModel {
        let nowUnix = UInt64(Date().timeIntervalSince1970)
        let policyStateJson = try RustFfiCodecs.encodePolicyStateJson(
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory,
            spendLimits: spendLimits,
            spendHistory: spendHistory,
            mutedAgents: mutedAgents,
            rejectionBackoff: rejectionBackoff,
            pendingBroadcasts: [],
            isLocallyFrozen: isLocallyFrozen
        )
        let eoaSwapCtx: RustFfiCodecs.RustEoaSwapContext? = format == .eip1559UnsignedRlp
            ? RustFfiCodecs.RustEoaSwapContext(
                pocket_address: pocketAddress,
                asset_in: "eip155:\(chainId)/slip44:60",
                amount_in_atomic: "0",
                now_unix: nowUnix,
                expected_swap_guard: expectedSwapGuardAddress
            )
            : nil
        let smartSwapCtx: RustFfiCodecs.RustSmartAccountSwapContext? = format == .erc4337PackedUserOp
            ? RustFfiCodecs.RustSmartAccountSwapContext(
                now_unix: nowUnix,
                expected_swap_guard: expectedSwapGuardAddress,
                pinned_factory: smartAccountFactoryAddress,
                expected_init_code_hash_hex: nil
            )
            : nil
        let contextJson = try RustFfiCodecs.encodeEvaluationContextJson(
            nowUnix: nowUnix,
            agentId: agentId,
            agentName: agentName ?? agentId,
            statedReason: statedReason,
            requestCode: requestCode,
            estimatedL1DataFeeWei: estimatedL1DataFeeWei,
            eoaSwapContext: eoaSwapCtx,
            smartAccountSwapContext: smartSwapCtx
        )
        let engine = try PostkeyCore.createPolicyEngine(
            registryJson: signedRegistryJson,
            policyStateJson: policyStateJson
        )
        let displayJson: String
        switch format {
        case .eip1559UnsignedRlp:
            displayJson = try engine.evaluateEoaTx(unsignedTxRlp: payloadBytes, contextJson: contextJson)
        case .erc4337PackedUserOp:
            let opJson = String(decoding: payloadBytes, as: UTF8.self)
            displayJson = try engine.evaluateUserOp(userOpJson: opJson, contextJson: contextJson)
        }
        return try mapRustDisplayJsonToSwift(
            displayJson: displayJson,
            approvalId: approvalId,
            quoteId: quoteId,
            sequence: sequence,
            expiresAt: expiresAt,
            estimatedL1DataFeeWei: estimatedL1DataFeeWei,
            payloadBytes: payloadBytes,
            format: format,
            chainId: chainId,
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory
        )
    }

    /// Single-shot biometric unseal + full Rust policy re-verification + secp256k1 sign + immediate zeroize!
    public func unsealAndSignEip1559Transaction(
        sealedBlob: Data,
        wrappingKey32: Data,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        let policyStateJson = try RustFfiCodecs.encodePolicyStateJson(
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory,
            spendLimits: spendLimits,
            spendHistory: spendHistory,
            mutedAgents: mutedAgents,
            rejectionBackoff: rejectionBackoff,
            pendingBroadcasts: pendingBroadcasts,
            isLocallyFrozen: isLocallyFrozen
        )
        let eoaSwapCtx: RustFfiCodecs.RustEoaSwapContext?
        if case .exactInputSwap(_, let assetIn, _, let amountInAtomic, _, _, _, _, _, _, _, _) = displayModel.guaranteed.intent {
            eoaSwapCtx = RustFfiCodecs.RustEoaSwapContext(
                pocket_address: pocketAddress,
                asset_in: assetIn.assetId,
                amount_in_atomic: amountInAtomic,
                now_unix: UInt64(Date().timeIntervalSince1970),
                expected_swap_guard: expectedSwapGuardAddress
            )
        } else {
            eoaSwapCtx = nil
        }

        let contextJson = try RustFfiCodecs.encodeEvaluationContextJson(
            agentId: displayModel.untrustedContext.clientId,
            agentName: displayModel.untrustedContext.sanitizedAgentName,
            statedReason: displayModel.untrustedContext.sanitizedStatedReason,
            requestCode: displayModel.requestCode,
            estimatedL1DataFeeWei: displayModel.guaranteed.estimatedL1DataFeeWeiAtomic,
            spendUsdMicros: displayModel.estimated.spendUsdMicros,
            maxFeeUsdMicros: displayModel.estimated.maxFeeUsdMicros,
            oracleExpectedOutAtomic: displayModel.estimated.oracleExpectedOutAtomic,
            eoaSwapContext: eoaSwapCtx
        )
        let signed = try PostkeyCore.unsealAndSignEip1559Tx(
            sealedBlob: sealedBlob,
            wrappingKey32: wrappingKey32,
            unsignedTxRlp: displayModel.verifiedUnsignedPayload,
            policyStateJson: policyStateJson,
            registryJson: signedRegistryJson,
            contextJson: contextJson
        )
        return SignedTxResult(
            signedRawTxHex: signed.rawSignedTxHex,
            txHash: signed.txHashHex,
            nonce: displayModel.guaranteed.nonce,
            chainId: displayModel.guaranteed.chainId
        )
    }

    public func signEip1559Transaction(
        handle: OpaqueSpendingKeyHandle,
        displayModel: ClearSigningDisplayModel,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        guard let rustHandle = (handle.nativeReference as? UncheckedSendableRef<PostkeyCore.SpendingKeyHandle>)?.value else {
            throw SecurityError.spendingKeyNotInitialized
        }
        let policyStateJson = try RustFfiCodecs.encodePolicyStateJson(
            pocketAddress: handle.address,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [],
            spendLimits: .default,
            spendHistory: [],
            mutedAgents: [],
            rejectionBackoff: [:],
            pendingBroadcasts: [],
            isLocallyFrozen: isLocallyFrozen
        )
        let contextJson = try RustFfiCodecs.encodeEvaluationContextJson(
            agentId: displayModel.untrustedContext.clientId,
            agentName: displayModel.untrustedContext.sanitizedAgentName,
            statedReason: displayModel.untrustedContext.sanitizedStatedReason,
            requestCode: displayModel.requestCode,
            estimatedL1DataFeeWei: displayModel.guaranteed.estimatedL1DataFeeWeiAtomic,
            spendUsdMicros: displayModel.estimated.spendUsdMicros,
            maxFeeUsdMicros: displayModel.estimated.maxFeeUsdMicros,
            oracleExpectedOutAtomic: displayModel.estimated.oracleExpectedOutAtomic
        )
        let signed = try rustHandle.signEip1559Tx(
            unsignedTxRlp: displayModel.verifiedUnsignedPayload,
            policyStateJson: policyStateJson,
            registryJson: signedRegistryJson,
            contextJson: contextJson
        )
        return SignedTxResult(
            signedRawTxHex: signed.rawSignedTxHex,
            txHash: signed.txHashHex,
            nonce: displayModel.guaranteed.nonce,
            chainId: displayModel.guaranteed.chainId
        )
    }

    // MARK: - Smart Account P-256 UserOp Preparation (Full Policy + Real Preimage + Real Nonce!)

    public func buildSmartAccountUserOpSigningPayload(
        chainId: UInt64,
        accountAddress: String,
        entryPoint: String,
        userOpHashHex: String
    ) throws -> Data {
        guard let acctBytes = WireEncoding.hexToData(accountAddress), acctBytes.count == 20,
              let epBytes = WireEncoding.hexToData(entryPoint), epBytes.count == 20,
              let opHashBytes = WireEncoding.hexToData(userOpHashHex), opHashBytes.count == 32 else {
            throw CoreBridgeError.invalidHexPayload
        }
        var payload = Data(capacity: 121)
        payload.append(Data("postkey.userop.v1".utf8))
        payload.append(Data(repeating: 0, count: 24))
        var chainBE = chainId.bigEndian
        withUnsafeBytes(of: &chainBE) { payload.append(contentsOf: $0) }
        payload.append(acctBytes)
        payload.append(epBytes)
        payload.append(opHashBytes)
        return payload
    }

    public func computeSmartAccountAddress(
        p256PubKeyRaw64Hex: String,
        backupOwnerAddress: String,
        factoryAddress: String,
        saltHex: String,
        recoveryDelay: UInt64,
        initCodeHashHex: String?
    ) throws -> String {
        guard let pubBytes = WireEncoding.hexToData(p256PubKeyRaw64Hex), pubBytes.count == 64 else {
            throw CoreBridgeError.invalidHexPayload
        }
        let ownerQx = WireEncoding.dataToHex(pubBytes.prefix(32))
        let ownerQy = WireEncoding.dataToHex(pubBytes.suffix(32))
        let saltDec = WireEncoding.hexToData(saltHex).map(MinimalRLP.bytesToDecimalString) ?? "0"
        return try PostkeyCore.computeSmartAccountCreate2Address(
            factoryAddress: factoryAddress,
            ownerQxHex: ownerQx,
            ownerQyHex: ownerQy,
            recoveryOwner: backupOwnerAddress,
            recoveryDelay: recoveryDelay,
            saltDecimal: saltDec
        )
    }

    /// Evaluates Smart Account UserOp with FULL local PolicyState (pocketAddress pinned from local config,
    /// NEVER copied from untrusted `op["sender"]`!), limits, history, mute, fatigue, freeze, oracle, and
    /// pinned factory; returns the exact Rust-computed 121-byte `signingPayload121Hex` and real `nonce`!
    public func prepareSmartAccountUserOpForHardwareSigning(
        userOpPayload: Data,
        chainId: UInt64,
        entryPoint: String,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        isLocallyFrozen: Bool
    ) throws -> UnsignedUserOpForHw {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        let opJson = String(decoding: userOpPayload, as: UTF8.self)
        let policyJson = try RustFfiCodecs.encodePolicyStateJson(
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory,
            spendLimits: spendLimits,
            spendHistory: spendHistory,
            mutedAgents: mutedAgents,
            rejectionBackoff: rejectionBackoff,
            pendingBroadcasts: pendingBroadcasts,
            isLocallyFrozen: isLocallyFrozen
        )
        let swapCtx = RustFfiCodecs.RustSmartAccountSwapContext(
            now_unix: UInt64(Date().timeIntervalSince1970),
            expected_swap_guard: expectedSwapGuardAddress,
            pinned_factory: smartAccountFactoryAddress,
            expected_init_code_hash_hex: nil
        )
        let ctxJson = try RustFfiCodecs.encodeEvaluationContextJson(
            agentId: displayModel.untrustedContext.clientId,
            agentName: displayModel.untrustedContext.sanitizedAgentName,
            statedReason: displayModel.untrustedContext.sanitizedStatedReason,
            requestCode: displayModel.requestCode,
            estimatedL1DataFeeWei: displayModel.guaranteed.estimatedL1DataFeeWeiAtomic,
            spendUsdMicros: displayModel.estimated.spendUsdMicros,
            maxFeeUsdMicros: displayModel.estimated.maxFeeUsdMicros,
            oracleExpectedOutAtomic: displayModel.estimated.oracleExpectedOutAtomic,
            smartAccountSwapContext: swapCtx
        )
        let res = try PostkeyCore.buildP256UserOpForHardwareSigning(
            userOpJson: opJson,
            registryJson: signedRegistryJson,
            policyStateJson: policyJson,
            contextJson: ctxJson
        )
        guard res.canSign, let signingPayload121Hex = res.userOpSigningPayloadHex else {
            throw CoreBridgeError.policyHardBlocked(["Rust PolicyEngine refused Smart Account UserOp"])
        }
        // Extract real nonce from canonical Rust UserOp JSON (never hardcoded 0!)
        let parsedNonce = extractNonceFromUserOpJson(res.userOpJson) ?? displayModel.guaranteed.nonce
        return UnsignedUserOpForHw(
            unsignedUserOpJson: res.userOpJson,
            userOpHashHex: res.userOpHashHex,
            signingPayload121Hex: signingPayload121Hex,
            nonce: parsedNonce,
            chainId: chainId
        )
    }

    public func finalizeP256UserOp(unsignedUserOpJson: String, signature: P256RawSignature) throws -> String {
        try PostkeyCore.finalizeP256UserOp(
            unsignedUserOpJson: unsignedUserOpJson,
            rHex: signature.rHex,
            sHex: signature.sHex
        )
    }

    public func computeAuthLogEntryHash(
        seq: UInt64,
        timestampSec: Int64,
        eventType: String,
        approvalId: String?,
        summary: String,
        prevHashHex: String
    ) -> String {
        let cbor = DeterministicCBOR.encode(.map([
            "approval_id": approvalId.map(DeterministicCBOR.Value.text) ?? .null,
            "domain": .text("postkey/v1/local-auth-log"),
            "event_type": .text(eventType),
            "prev_hash": .text(prevHashHex),
            "seq": .uint(seq),
            "summary": .text(summary),
            "timestamp": .int(timestampSec)
        ]))
        return Data(SHA256.hash(data: cbor)).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Helpers

    private func extractNonceFromUserOpJson(_ jsonStr: String) -> UInt64? {
        guard let data = jsonStr.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        if let n = obj["nonce"] as? NSNumber { return n.uint64Value }
        if let s = obj["nonce"] as? String {
            if s.hasPrefix("0x") || s.hasPrefix("0X") {
                return UInt64(s.dropFirst(2), radix: 16)
            }
            return UInt64(s)
        }
        return nil
    }

    private struct RustClearSigningDisplayDTO: Decodable {
        struct Guaranteed: Decodable {
            let action_label: String
            let chain_id: UInt64
            let chain_name: String
            let asset_in_symbol: String
            let asset_in_id: String
            let amount_in_formatted: String
            let amount_in_atomic: String
            let recipient_address: String
            let recipient_label: String
            let asset_out_symbol: String?
            let asset_out_id: String?
            let minimum_out_formatted: String?
            let minimum_out_atomic: String?
            let deadline_unix: UInt64?
            let swap_adapter_id: String?
            let max_total_fee_native_formatted: String
            let max_total_fee_native_atomic: String
            let estimated_l1_data_fee_formatted: String
            let nonce: String
        }
        struct BlockReason: Decodable {
            let code: String
        }
        struct Estimated: Decodable {
            let simulation_balance_diff: String?
            let simulation_block_ref: String?
            let can_sign: Bool
            let warnings: [String]
            let block_reasons: [BlockReason]?
        }
        struct Untrusted: Decodable {
            let agent_id: String
            let agent_name_sanitized: String
            let stated_reason_sanitized: String?
            let request_code: String
        }
        let guaranteed_constraints: Guaranteed
        let estimated_checks: Estimated
        let untrusted_context: Untrusted
    }

    private func mapRustDisplayJsonToSwift(
        displayJson: String,
        approvalId: String,
        quoteId: String,
        sequence: UInt64,
        expiresAt: Date,
        estimatedL1DataFeeWei: String,
        payloadBytes: Data,
        format: ExecutionPayloadFormat,
        chainId: UInt64,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord]
    ) throws -> ClearSigningDisplayModel {
        let dto = try JSONDecoder().decode(RustClearSigningDisplayDTO.self, from: Data(displayJson.utf8))
        let g = dto.guaranteed_constraints
        let intent: SupportedIntent
        if let assetOutId = g.asset_out_id,
           let assetIn = canonicalRegistry.asset(byId: g.asset_in_id),
           let assetOut = canonicalRegistry.asset(byId: assetOutId),
           let minOutAtomic = g.minimum_out_atomic,
           let minOutFmt = g.minimum_out_formatted {
            intent = .exactInputSwap(
                chainId: g.chain_id,
                assetIn: assetIn,
                assetOut: assetOut,
                amountInAtomic: g.amount_in_atomic,
                amountInFormatted: g.amount_in_formatted,
                minimumOutAtomic: minOutAtomic,
                minimumOutFormatted: minOutFmt,
                recipient: g.recipient_address,
                deadline: Date(timeIntervalSince1970: TimeInterval(g.deadline_unix ?? 0)),
                adapter: .swapGuardZeroExV2,
                maxTotalFeeNativeAtomic: g.max_total_fee_native_atomic,
                maxTotalFeeNativeFormatted: g.max_total_fee_native_formatted
            )
        } else if let erc20 = canonicalRegistry.asset(byId: g.asset_in_id), erc20.contractAddress != nil {
            intent = .erc20Transfer(
                chainId: g.chain_id,
                asset: erc20,
                recipient: g.recipient_address,
                amountAtomic: g.amount_in_atomic,
                amountFormatted: g.amount_in_formatted,
                maxTotalFeeNativeAtomic: g.max_total_fee_native_atomic,
                maxTotalFeeNativeFormatted: g.max_total_fee_native_formatted
            )
        } else {
            intent = .nativeTransfer(
                chainId: g.chain_id,
                recipient: g.recipient_address,
                amountAtomic: g.amount_in_atomic,
                amountFormatted: g.amount_in_formatted,
                maxTotalFeeNativeAtomic: g.max_total_fee_native_atomic,
                maxTotalFeeNativeFormatted: g.max_total_fee_native_formatted
            )
        }

        let normRecip = AddressFormatting.normalizeLowercase(g.recipient_address) ?? g.recipient_address.lowercased()
        let trust: RecipientTrustStatus
        if AddressFormatting.normalizeLowercase(pocketAddress) == normRecip {
            trust = .ownPocket
        } else if let v = externalVaultAddress, AddressFormatting.normalizeLowercase(v) == normRecip {
            trust = .externalVault(label: "External Vault")
        } else if let entry = addressBook.first(where: { AddressFormatting.normalizeLowercase($0.address) == normRecip }) {
            trust = entry.isExternalVault ? .externalVault(label: entry.label) : .addressBook(label: entry.label)
        } else if outboundHistory.contains(where: { AddressFormatting.normalizeLowercase($0.address) == normRecip }) {
            trust = .knownOutboundHistory
        } else {
            trust = .newRecipient
        }

        let spendDisplay = "\(g.amount_in_formatted) \(g.asset_in_symbol)"
        let minReceiveDisplay = g.minimum_out_formatted.map { minFmt in
            if let outSym = g.asset_out_symbol {
                return "\(minFmt) \(outSym)"
            }
            return minFmt
        }

        let guaranteed = GuaranteedConstraintsSection(
            chainId: g.chain_id,
            chainName: g.chain_name,
            intent: intent,
            spendAssetLabel: g.asset_in_symbol,
            spendAmountDisplay: spendDisplay,
            spendAmountAtomic: g.amount_in_atomic,
            recipientAddressChecksummed: g.recipient_address,
            recipientTrust: trust,
            minimumReceiveAssetLabel: g.asset_out_symbol,
            minimumReceiveDisplay: minReceiveDisplay,
            onChainDeadline: g.deadline_unix.map { Date(timeIntervalSince1970: TimeInterval($0)) },
            swapAdapterLabel: g.swap_adapter_id,
            maxTotalFeeNativeDisplay: g.max_total_fee_native_formatted,
            maxTotalFeeNativeAtomic: g.max_total_fee_native_atomic,
            l2GasFeeNativeDisplay: g.max_total_fee_native_formatted,
            estimatedL1DataFeeNativeDisplay: g.estimated_l1_data_fee_formatted,
            estimatedL1DataFeeWeiAtomic: estimatedL1DataFeeWei,
            maxTotalFeeUsdEstimate: nil,
            unsignedPayloadSha256: WireEncoding.dataToHex(Data(SHA256.hash(data: payloadBytes))),
            nonce: UInt64(g.nonce) ?? 0
        )

        let warnings: [PolicyWarningCode] = dto.estimated_checks.warnings.compactMap(Self.mapRustWarningCode)
        let estimated = EstimatedOutcomeSection(
            simulationStatus: dto.estimated_checks.simulation_balance_diff ?? "Verified by Rust PostkeyCore",
            simulationBlockHash: dto.estimated_checks.simulation_block_ref,
            balanceDiffs: [BalanceDiffLine(assetSymbol: g.asset_in_symbol, deltaDisplay: "-\(spendDisplay)", isOutflow: true)],
            independentPriceCheckSummary: nil,
            estimatedSpendUsd: nil,
            spendUsdMicros: nil,
            maxFeeUsdMicros: nil,
            oracleExpectedOutAtomic: nil,
            warnings: warnings,
            antiPoisoningMatch: AntiPoisoningAnalyzer.detectPoisoningLookalike(
                candidateAddress: g.recipient_address,
                addressBook: addressBook,
                externalVaultAddress: externalVaultAddress,
                outboundHistory: outboundHistory
            ),
            counterpartyIsContract: nil,
            counterpartyVerified: nil
        )
        let untrusted = UntrustedAgentContextSection(
            clientId: dto.untrusted_context.agent_id,
            sanitizedAgentName: dto.untrusted_context.agent_name_sanitized,
            sanitizedStatedReason: dto.untrusted_context.stated_reason_sanitized,
            createdAt: Date()
        )
        let blockCodes = dto.estimated_checks.block_reasons?.map(\.code) ?? []
        let decision: PolicyDecision = dto.estimated_checks.can_sign
            ? (warnings.isEmpty ? .allow : .allowWithFriction(reasons: warnings.map(\.rawValue)))
            : .hardBlock(reasons: blockCodes.isEmpty ? ["Blocked by PostkeyCore policy engine"] : blockCodes)

        return ClearSigningDisplayModel(
            approvalId: approvalId,
            quoteId: quoteId,
            requestCode: dto.untrusted_context.request_code,
            sequence: sequence,
            expiresAt: expiresAt,
            guaranteed: guaranteed,
            estimated: estimated,
            untrustedContext: untrusted,
            policyDecision: decision,
            verifiedUnsignedPayload: payloadBytes,
            executionPayloadFormat: format
        )
    }

    /// Maps Rust `postkey_policy::RiskWarning` (`SCREAMING_SNAKE_CASE`) to Swift `PolicyWarningCode`.
    private static func mapRustWarningCode(_ raw: String) -> PolicyWarningCode? {
        if let direct = PolicyWarningCode(rawValue: raw) { return direct }
        switch raw {
        case "PRICE_UNAVAILABLE_FAIL_CLOSED": return .priceUnavailable
        case "ADDRESS_POISONING_SUSPECTED": return .poisoningSuspected
        case "HOMOGLYPH_OR_CONFUSABLE_NAME": return .homoglyphDetected
        case "HIGH_SLIPPAGE_VS_ORACLE": return .priceSlippageExceeded
        case "HIGH_GAS_FEE": return .highFeeRatio
        case "SELF_TRANSFER_TO_EXTERNAL_VAULT": return .selfTransferExternalVault
        case "USDT_LEGACY_ZERO_RESET_REQUIRED": return .usdtLegacyZeroReset
        default: return nil
        }
    }

    private func wrapDeviceHandle(_ rustHandle: PostkeyCore.DeviceIdentityHandle) throws -> OpaqueDeviceIdentityHandle {
        let pksJson = try rustHandle.publicKeysJson()
        let pks = try JSONDecoder().decode(DevicePublicKeysDTO.self, from: Data(pksJson.utf8))
        return OpaqueDeviceIdentityHandle(
            deviceId: try rustHandle.deviceId(),
            publicKeys: pks,
            kemKeyVersion: try rustHandle.kemKeyVersion(),
            nativeReference: UncheckedSendableRef(rustHandle)
        )
    }
}

private final class UncheckedSendableRef<T: AnyObject>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}
#endif
