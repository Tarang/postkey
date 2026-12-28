import Foundation
import Observation

public enum ApprovalExecutionResult: Sendable, Equatable {
    case broadcastSubmitted(txHash: String, chainId: UInt64)
    case broadcastSubmissionUnknown(reason: String)
}

/// Root dependency injection container and orchestrator for the Postkey iOS app.
@MainActor
@Observable
public final class AppContainer {
    public let coreBridge: PostkeyCoreBridging
    public let spendingStore: SpendingKeyStoreProtocol
    public let deviceKeyStore: DeviceKeyStoreProtocol
    public let policyStore: LocalPolicyStore
    public let authLog: AuthorizationLogStore
    public let nonceTracker: NonceTrackerStore
    public let workerClient: WorkerAPIClient
    public let broadcastService: DirectBroadcastService
    public let verifier: IndependentVerifierService
    public let inboxService: PendingInboxService
    public let pushManager: PushNotificationManager
    public let biometricRecovery: BiometricRecoveryManager
    public let recoveryService: RecoveryKitService

    public private(set) var cachedDeviceHandle: OpaqueDeviceIdentityHandle?
    public var lastGlobalBannerError: String?
    public private(set) var isProcessingApproval = false
    // A pending SwiftUI task can outlive its screen during a wallet switch.
    // Never begin another approval or restart that wallet's inbox off screen.
    var isSelectedWallet = true
    private var receiptTask: Task<Void, Never>?

    public init(
        coreBridge: PostkeyCoreBridging? = nil,
        spendingStore: SpendingKeyStoreProtocol? = nil,
        deviceKeyStore: DeviceKeyStoreProtocol? = nil,
        policyStore: LocalPolicyStore? = nil,
        authLog: AuthorizationLogStore? = nil,
        nonceTracker: NonceTrackerStore? = nil,
        urlSession: URLSession? = nil,
        ledgerProfile: Bool = false,
        standardProfileID: UUID? = nil
    ) {
        let bridge: PostkeyCoreBridging
        if let injected = coreBridge {
            bridge = injected
        } else {
            #if POSTKEY_CORE_FFI_LINKED
            bridge = (try? UniFFIPostkeyCoreBridge()) ?? FailClosedUnlinkedCoreBridge()
            #elseif DEBUG || TESTING
            bridge = DefaultPostkeyCoreBridge()
            #else
            bridge = FailClosedUnlinkedCoreBridge()
            #endif
        }
        let hardenedSession = urlSession ?? WorkerAPIClient.makeHardenedNoRedirectSession()
        func profileURL(_ file: String) -> URL? {
            if ledgerProfile { return LedgerProfile.storageURL(file) }
            return standardProfileID.map { LedgerProfile.standardStorageURL($0, file) }
        }
        let bioManager = BiometricRecoveryManager(ledgerProfile: ledgerProfile, standardProfileID: standardProfileID)
        let policy = policyStore ?? LocalPolicyStore(storageURL: profileURL("local-policy-state.json"))
        let spending = spendingStore ?? SecureEnclaveSpendingKeyStore(
            ledgerProfile: ledgerProfile, standardProfileID: standardProfileID,
            standardVaultID: policy.pocketConfig?.standardVaultID
        ) { secErr in
            Task { @MainActor in
                bioManager.handleSecurityError(secErr)
            }
        }
        let deviceStore = deviceKeyStore ?? KeychainDeviceKeyStore(ledgerProfile: ledgerProfile, standardProfileID: standardProfileID)
        let log = authLog ?? AuthorizationLogStore(coreBridge: bridge, storageURL: profileURL("receipts.json"))
        let nonces = nonceTracker ?? NonceTrackerStore(storageURL: profileURL("nonces.json"))
        let worker = WorkerAPIClient(session: hardenedSession, coreBridge: bridge)
        let broadcast = DirectBroadcastService(session: hardenedSession, workerClient: worker)
        let indieVerifier = IndependentVerifierService(session: hardenedSession)
        let inbox = PendingInboxService(
            workerClient: worker,
            coreBridge: bridge,
            verifier: indieVerifier,
            policyStore: policy,
            authLog: log
        )
        let push = PushNotificationManager()

        self.coreBridge = bridge
        self.spendingStore = spending
        self.deviceKeyStore = deviceStore
        self.policyStore = policy
        self.authLog = log
        self.nonceTracker = nonces
        self.workerClient = worker
        self.broadcastService = broadcast
        self.verifier = indieVerifier
        self.inboxService = inbox
        self.pushManager = push
        self.biometricRecovery = bioManager
        self.recoveryService = RecoveryKitService(coreBridge: bridge, spendingStore: spending)

        // An empty draft may be cancelled without leaving a device identity behind.
        if standardProfileID == nil || policy.pocketConfig != nil {
            self.cachedDeviceHandle = try? loadOrInitializeDeviceIdentity()
        }
        push.onNotificationTappedRefreshInbox = { [weak self] in
            Task { @MainActor in
                await self?.refreshInboxNow()
            }
        }
    }

    // MARK: - Device Identity (Non-Spending: AfterFirstUnlockThisDeviceOnly, No Biometry)

    @discardableResult
    public func loadOrInitializeDeviceIdentity() throws -> OpaqueDeviceIdentityHandle {
        if let existing = cachedDeviceHandle {
            return existing
        }
        var wrapKey = try deviceKeyStore.loadOrCreateDeviceWrappingKey32()
        defer { SecureMemory.zeroize(&wrapKey) }

        do {
            let sealed = try deviceKeyStore.loadSealedDeviceIdentity()
            let unsealed = try coreBridge.unsealDeviceIdentity(sealedBlob: sealed.sealedIdentityBlob, wrappingKey32: wrapKey)
            cachedDeviceHandle = unsealed
            return unsealed
        } catch SecurityError.deviceIdentityNotInitialized {
            // Only a missing identity permits provisioning a new one.
        }

        let newDeviceId = "ios-\(UUID().uuidString.lowercased())"
        let generated = try coreBridge.generateDeviceIdentity(deviceId: newDeviceId)
        let sealedBlob = try coreBridge.sealDeviceIdentity(generated, wrappingKey32: wrapKey)
        try deviceKeyStore.saveSealedDeviceIdentity(
            SealedDeviceIdentityRecord(
                deviceId: newDeviceId,
                kemKeyVersion: generated.kemKeyVersion,
                sealedIdentityBlob: sealedBlob,
                createdAt: Date(),
                lastKemRotatedAt: nil
            )
        )
        cachedDeviceHandle = generated
        return generated
    }

    /// Rotates per-device `device-kem` (X-Wing) keys for forward secrecy without touching spending keys.
    public func rotateDeviceKem() async throws {
        let current = try loadOrInitializeDeviceIdentity()
        let (rotatedHandle, request) = try coreBridge.rotateDeviceKem(current)

        var wrapKey = try deviceKeyStore.loadOrCreateDeviceWrappingKey32()
        defer { SecureMemory.zeroize(&wrapKey) }
        let sealedBlob = try coreBridge.sealDeviceIdentity(rotatedHandle, wrappingKey32: wrapKey)
        try deviceKeyStore.saveSealedDeviceIdentity(
            SealedDeviceIdentityRecord(
                deviceId: rotatedHandle.deviceId,
                kemKeyVersion: rotatedHandle.kemKeyVersion,
                sealedIdentityBlob: sealedBlob,
                createdAt: Date(),
                lastKemRotatedAt: Date()
            )
        )
        cachedDeviceHandle = rotatedHandle

        if let worker = policyStore.pairedWorker {
            try await workerClient.rotateDeviceKem(request: request, worker: worker, deviceHandle: rotatedHandle)
        }
        authLog.append(eventType: "DEVICE_KEM_ROTATED", summary: "Rotated X-Wing device-kem to v\(rotatedHandle.kemKeyVersion)")
    }

    public func stopLiveServices() {
        receiptTask?.cancel()
        receiptTask = nil
        inboxService.stopSync()
    }

    public func startLiveServices() {
        guard isSelectedWallet else { return }
        receiptTask?.cancel()
        receiptTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.checkReceipts()
                guard self != nil else { return }
                try? await Task.sleep(for: .seconds(15))
            }
        }
        let handle = try? loadOrInitializeDeviceIdentity()
        inboxService.startForegroundSync { [weak self] in
            MainActor.assumeIsolated {
                self?.cachedDeviceHandle
            }
        }
        if let worker = policyStore.pairedWorker, let handle {
            Task {
                await pushManager.uploadTokenIfNeeded(workerClient: workerClient, worker: worker, deviceHandle: handle)
            }
        }
    }

    private func checkReceipts() async {
        guard !isProcessingApproval, let pocket = policyStore.pocketConfig else { return }
        await broadcastService.reconcilePendingTransactions(
            nonceTracker: nonceTracker, rpcPrefs: policyStore.state.rpcPreferences,
            worker: policyStore.pairedWorker, deviceHandle: cachedDeviceHandle, pocket: pocket,
            authLog: authLog
        )
    }

    public func refreshInboxNow() async {
        guard isSelectedWallet, let handle = try? loadOrInitializeDeviceIdentity() else { return }
        await inboxService.refreshNow(deviceHandle: handle)
    }

    // MARK: - Biometric Approve & Direct Phone Broadcast

    /// Executes the full clear-signing approval pipeline:
    /// 1. Enforces offline Panic Freeze, policy hard-blocks, expiry, and `biometryCurrentSet` validity.
    /// 2. Re-quotes near-expiry transactions and verifies reviewed on-chain constraints NEVER mutated silently.
    /// 3. Unlocks spending key with FRESH per-operation `LAContext` biometry.
    /// 4. Broadcasts DIRECTLY from phone to EVM RPC / ERC-4337 Bundler (never handing raw signed tx to Worker!).
    /// 5. Records outbound recipient, cumulative spend, nonce, and hash-chained local auth log.
    public func approveAndBroadcast(_ originalModel: ClearSigningDisplayModel) async throws -> ApprovalExecutionResult {
        guard isSelectedWallet else { throw DirectBroadcastError.requestChanged }
        guard let pocket = policyStore.pocketConfig else {
            throw SecurityError.spendingKeyNotInitialized
        }
        guard !isProcessingApproval else { throw DirectBroadcastError.alreadySubmitted }
        isProcessingApproval = true
        defer { isProcessingApproval = false }
        try nonceTracker.checkAvailable(approvalId: originalModel.approvalId, chainId: originalModel.guaranteed.chainId,
                                        pocketAddress: pocket.pocketAddress, nonce: originalModel.guaranteed.nonce)
        guard !policyStore.isLocallyFrozen, !inboxService.coordinatorFrozen else {
            throw CoreBridgeError.panicFrozenOffline
        }
        guard !biometricRecovery.isSigningBlockedByBiometry else {
            throw SecurityError.biometrySetChangedRequiresRecovery
        }
        guard Date() < originalModel.expiresAt else { throw DirectBroadcastError.requestChanged }
        if case .hardBlock(let reasons) = originalModel.policyDecision {
            throw CoreBridgeError.policyHardBlocked(reasons)
        }

        guard let paired = policyStore.pairedWorker, inboxService.isCurrent(originalModel) else {
            throw DirectBroadcastError.requestChanged
        }
        let deviceHandle = try loadOrInitializeDeviceIdentity()
        var modelToSign = originalModel

        // Re-quote on phone open if tight TTL is near expiry (< 15s left), strictly running
        // independent RPC/price/USD-cap verification, checking `.hardBlock`, and asserting reviewed bounds!
        if originalModel.expiresAt.timeIntervalSinceNow < 15 {
            let worker = paired
            let refreshedWire = try await workerClient.requoteApproval(
                approvalId: originalModel.approvalId,
                worker: worker,
                deviceHandle: deviceHandle
            )
            let refreshedModel = try inboxService.decodeSingleWireItem(
                item: refreshedWire,
                worker: worker,
                pocket: pocket,
                deviceHandle: deviceHandle
            )
            modelToSign = try await verifyAndValidateRequote(
                original: originalModel,
                refreshedDecoded: refreshedModel
            )
        }

        let checkedModel = modelToSign
        let validate: @MainActor @Sendable () throws -> Void = { [self] in
            try Task.checkCancellation()
            guard pocket == policyStore.pocketConfig, paired == policyStore.pairedWorker,
                  !inboxService.coordinatorFrozen, !policyStore.isLocallyFrozen,
                  !biometricRecovery.isSigningBlockedByBiometry,
                  !policyStore.isAgentMuted(checkedModel.untrustedContext.clientId),
                  Date() < checkedModel.expiresAt,
                  checkedModel.executionPayloadFormat == (pocket.pocketMode == .standardEOA ? .eip1559UnsignedRlp : .erc4337PackedUserOp)
            else { throw DirectBroadcastError.requestChanged }
            try policyStore.checkRequiredPrices(checkedModel.estimated)
        }
        if pocket.ledgerChainID != nil {
            try await LedgerPolicyReader().validatePayment(pocket: pocket, model: modelToSign)
        }
        // A request can be cancelled by the app while the review sheet is open.
        // Verify the current revision just before prompting for biometrics.
        let current = try await workerClient.fetchDeviceApproval(
            approvalId: checkedModel.approvalId, worker: paired, deviceHandle: deviceHandle
        )
        guard current.state == .pendingApproval,
              current.approvalId == checkedModel.approvalId,
              current.quoteId == checkedModel.quoteId,
              current.sequence == checkedModel.sequence,
              current.clientId == checkedModel.untrustedContext.clientId,
              current.chainId == checkedModel.guaranteed.chainId
        else { throw DirectBroadcastError.requestChanged }
        try validate()

        // Account for the spend before the send starts, even if iOS terminates
        // this process after the provider accepts it but before we get a reply.
        let recordSpend: @MainActor @Sendable () -> Void = { [self] in
            policyStore.recordCommittedSpend(
                approvalId: checkedModel.approvalId,
                assetId: spendAssetId(from: checkedModel.guaranteed.intent),
                amountAtomic: checkedModel.guaranteed.spendAmountAtomic,
                usdEstimate: checkedModel.estimated.spendUsdMicros.map {
                    WireEncoding.formatAtomicDecimal($0, decimals: 6)
                } ?? checkedModel.estimated.estimatedSpendUsd
            )
        }

        let reasonText = "Approve \(modelToSign.guaranteed.spendAmountDisplay) on \(modelToSign.guaranteed.chainName) (\(modelToSign.requestCode))"
        let outcome: BroadcastOutcome

        let expectedSwapGuard = policyStore.state.rpcPreferences.swapGuardAddress(for: modelToSign.guaranteed.chainId)

        switch pocket.pocketMode {
        case .standardEOA:
            // Option B: SE-ECIES unwrap of 32-byte KEK with FRESH LAContext -> single-shot PostkeyCore
            // unseal + full policy re-verify + sign + immediate zeroize (NEVER caches unlocked spending handle!)
            let (sealedVault, wrappedKek) = try spendingStore.loadSealedStandardVault()
            var rawKek = try spendingStore.unwrapVaultKeyWithFreshBiometry(wrappedKek, localizedReason: reasonText)
            defer { SecureMemory.zeroize(&rawKek) }

            let signed = try coreBridge.unsealAndSignEip1559Transaction(
                sealedBlob: sealedVault,
                wrappingKey32: rawKek,
                displayModel: modelToSign,
                pocketAddress: pocket.pocketAddress,
                addressBook: policyStore.state.addressBook,
                externalVaultAddress: policyStore.externalVaultAddress,
                outboundHistory: policyStore.state.outboundHistory,
                spendLimits: policyStore.state.spendLimits,
                spendHistory: policyStore.state.spendHistory,
                mutedAgents: policyStore.state.mutedAgentIds,
                rejectionBackoff: policyStore.state.rejectionBackoffByClient,
                pendingBroadcasts: nonceTracker.residualRiskPendingTxs,
                expectedSwapGuardAddress: expectedSwapGuard,
                isLocallyFrozen: policyStore.isLocallyFrozen
            )

            SecureMemory.zeroize(&rawKek)
            guard Date() < modelToSign.expiresAt else { throw DirectBroadcastError.requestChanged }
            outcome = try await broadcastService.broadcastSignedEoaTransaction(
                signedRawTxHex: signed.signedRawTxHex,
                expectedTxHash: signed.txHash,
                approvalId: modelToSign.approvalId,
                chainId: signed.chainId,
                pocketAddress: pocket.pocketAddress,
                nonce: signed.nonce,
                rpcPrefs: policyStore.state.rpcPreferences,
                nonceTracker: nonceTracker,
                worker: paired,
                deviceHandle: deviceHandle,
                validateBeforeSend: validate,
                onReserved: recordSpend
            )

        case .smartAccountP256:
            // Option A: Full local policy-verified Smart Account UserOp preparation -> hardware-isolated
            // Secure Enclave P-256 signature over exact Rust-returned 121-byte preimage (`SHA256withECDSA`)
            // + low-s normalization -> 65-byte `0x01 || r || s` + bundler hash verification!
            guard let chain = SupportedChain.byChainId(modelToSign.guaranteed.chainId) else {
                throw DirectBroadcastError.missingChainConfig(modelToSign.guaranteed.chainId)
            }
            let hwOp = try coreBridge.prepareSmartAccountUserOpForHardwareSigning(
                userOpPayload: modelToSign.verifiedUnsignedPayload,
                chainId: modelToSign.guaranteed.chainId,
                entryPoint: chain.entryPointV07,
                displayModel: modelToSign,
                pocketAddress: pocket.pocketAddress,
                smartAccountFactoryAddress: pocket.smartAccountFactoryAddress,
                expectedSwapGuardAddress: expectedSwapGuard,
                addressBook: policyStore.state.addressBook,
                externalVaultAddress: policyStore.externalVaultAddress,
                outboundHistory: policyStore.state.outboundHistory,
                spendLimits: policyStore.state.spendLimits,
                spendHistory: policyStore.state.spendHistory,
                mutedAgents: policyStore.state.mutedAgentIds,
                rejectionBackoff: policyStore.state.rejectionBackoffByClient,
                pendingBroadcasts: nonceTracker.residualRiskPendingTxs,
                isLocallyFrozen: policyStore.isLocallyFrozen
            )
            guard let preimage121 = WireEncoding.hexToData(hwOp.signingPayload121Hex), preimage121.count == 121 else {
                throw CoreBridgeError.invalidHexPayload
            }
            let p256Sig = try spendingStore.signSmartPocketMessageSHA256(preimage121, localizedReason: reasonText)
            let finalizedOp = try coreBridge.finalizeP256UserOp(
                unsignedUserOpJson: hwOp.unsignedUserOpJson,
                signature: p256Sig
            )

            guard Date() < modelToSign.expiresAt else { throw DirectBroadcastError.requestChanged }
            outcome = try await broadcastService.broadcastSignedSmartAccountUserOp(
                finalizedUserOpJson: finalizedOp,
                expectedUserOpHash: hwOp.userOpHashHex,
                approvalId: modelToSign.approvalId,
                chainId: hwOp.chainId,
                pocketAddress: pocket.pocketAddress,
                nonce: hwOp.nonce,
                rpcPrefs: policyStore.state.rpcPreferences,
                nonceTracker: nonceTracker,
                worker: paired,
                deviceHandle: deviceHandle,
                validateBeforeSend: validate,
                onReserved: recordSpend
            )
        }

        policyStore.resetAgentRejectionBackoff(clientId: modelToSign.untrustedContext.clientId)

        switch outcome {
        case .submitted(let txHash):
            policyStore.recordVerifiedOutboundRecipient(
                address: modelToSign.guaranteed.recipientAddressChecksummed,
                chainId: modelToSign.guaranteed.chainId,
                txHash: txHash
            )
            authLog.append(
                eventType: "APPROVAL_SIGNED_AND_BROADCAST",
                approvalId: modelToSign.approvalId,
                summary: "Signed & broadcast \(modelToSign.guaranteed.spendAmountDisplay) to \(modelToSign.guaranteed.recipientAddressChecksummed) tx=\(txHash)"
            )
            await refreshInboxNow()
            return .broadcastSubmitted(txHash: txHash, chainId: modelToSign.guaranteed.chainId)

        case .submissionUnknown(let reason):
            authLog.append(
                eventType: "APPROVAL_SUBMISSION_UNKNOWN",
                approvalId: modelToSign.approvalId,
                summary: "Uncertain RPC broadcast (\(reason)) — DO NOT AUTO-RETRY; awaiting on-chain reconciliation"
            )
            await refreshInboxNow()
            return .broadcastSubmissionUnknown(reason: reason)
        }
    }

    /// Rejects an approval using ONLY `device-auth` — NEVER touches or unlocks spending keys!
    public func rejectApproval(_ model: ClearSigningDisplayModel, reasonCode: String = "USER_REJECTED") async throws {
        guard !isProcessingApproval, !nonceTracker.alreadyHandled(model.approvalId),
              let worker = policyStore.pairedWorker else { throw DirectBroadcastError.requestChanged }
        isProcessingApproval = true
        defer { isProcessingApproval = false }
        let handle = try loadOrInitializeDeviceIdentity()
        try await workerClient.submitApprovalDecision(
            approvalId: model.approvalId,
            request: ApprovalDecisionRequest(decision: "rejected", txHash: nil, nonce: nil, reasonCode: reasonCode),
            worker: worker,
            deviceHandle: handle
        )
        policyStore.recordAgentRejection(clientId: model.untrustedContext.clientId)
        authLog.append(
            eventType: "APPROVAL_REJECTED",
            approvalId: model.approvalId,
            summary: "Declined \(model.requestCode) from \(model.untrustedContext.sanitizedAgentName)"
        )
        inboxService.removeDeclined(model.approvalId)
        await inboxService.refreshNow(deviceHandle: handle)
    }

    /// Re-verifies a refreshed requote through `IndependentVerifierService` (preserving USD caps,
    /// oracle slippage bounds, and `estimatedSpendUsd` for rolling ledger accounting), fails closed on
    /// `.hardBlock`, and asserts reviewed on-chain constraints NEVER mutated!
    public func verifyAndValidateRequote(
        original: ClearSigningDisplayModel,
        refreshedDecoded: ClearSigningDisplayModel,
        verifierOverride: IndependentVerifierService? = nil
    ) async throws -> ClearSigningDisplayModel {
        let activeVerifier = verifierOverride ?? verifier
        let independentlyVerified = await activeVerifier.independentlyVerify(
            model: refreshedDecoded,
            rpcPrefs: policyStore.state.rpcPreferences,
            spendLimits: policyStore.state.spendLimits,
            spendHistory: policyStore.state.spendHistory
        )
        let verifiedRefreshed = policyStore.applyingPriceRequirement(to: independentlyVerified)
        if case .hardBlock(let reasons) = verifiedRefreshed.policyDecision {
            throw CoreBridgeError.policyHardBlocked(reasons)
        }
        try assertRequotePreservesReviewedConstraints(original: original, refreshed: verifiedRefreshed)
        return verifiedRefreshed
    }

    /// Ensures a refreshed requote NEVER silently mutates user-reviewed spend/recipient/minOut/fee/adapter bounds.
    public func assertRequotePreservesReviewedConstraints(
        original: ClearSigningDisplayModel,
        refreshed: ClearSigningDisplayModel
    ) throws {
        guard refreshed.approvalId == original.approvalId,
              refreshed.untrustedContext.clientId == original.untrustedContext.clientId,
              refreshed.executionPayloadFormat == original.executionPayloadFormat,
              refreshed.guaranteed.chainId == original.guaranteed.chainId,
              spendAssetId(from: refreshed.guaranteed.intent) == spendAssetId(from: original.guaranteed.intent),
              refreshed.guaranteed.recipientAddressChecksummed.lowercased() == original.guaranteed.recipientAddressChecksummed.lowercased(),
              refreshed.guaranteed.spendAssetLabel == original.guaranteed.spendAssetLabel,
              compareDecimalUnsignedStrings(refreshed.guaranteed.spendAmountAtomic, original.guaranteed.spendAmountAtomic) <= 0,
              compareDecimalUnsignedStrings(refreshed.guaranteed.maxTotalFeeNativeAtomic, original.guaranteed.maxTotalFeeNativeAtomic) <= 0,
              refreshed.guaranteed.minimumReceiveAssetLabel == original.guaranteed.minimumReceiveAssetLabel,
              refreshed.guaranteed.swapAdapterLabel == original.guaranteed.swapAdapterLabel else {
            throw CoreBridgeError.policyHardBlocked(["Refreshed quote violated reviewed constraints (recipient, amount, max fee, or adapter) — aborting sign."])
        }
        if case .exactInputSwap(_, _, _, _, _, let origMinOut, _, _, _, _, _, _) = original.guaranteed.intent,
           case .exactInputSwap(_, _, _, _, _, let newMinOut, _, _, _, _, _, _) = refreshed.guaranteed.intent {
            if compareDecimalUnsignedStrings(newMinOut, origMinOut) < 0 {
                throw CoreBridgeError.policyHardBlocked(["Refreshed swap lowered minimum output below reviewed bound."])
            }
        }
    }

    private func spendAssetId(from intent: SupportedIntent) -> String {
        switch intent {
        case .nativeTransfer(let chainId, _, _, _, _, _):
            return "eip155:\(chainId)/slip44:60"
        case .erc20Transfer(_, let asset, _, _, _, _, _):
            return asset.assetId
        case .exactInputSwap(_, let assetIn, _, _, _, _, _, _, _, _, _, _):
            return assetIn.assetId
        }
    }
}
