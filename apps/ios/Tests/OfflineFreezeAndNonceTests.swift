import XCTest
@testable import Postkey

final class OfflineFreezeAndNonceTests: XCTestCase {

    @MainActor
    func testReplacingOfflineWalletDetachesOldRouteButKeepsLocalFreeze() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let file = tempDir.appendingPathComponent("policy.json")
        let policy = LocalPolicyStore(storageURL: file)
        func wallet(_ address: String) -> PocketConfiguration {
            PocketConfiguration(pocketMode: .standardEOA, pocketAddress: address,
                                smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
                                smartAccountFactoryAddress: nil, smartAccountSaltHex: nil,
                                isBackupVerified: true, createdAt: Date())
        }
        let a = "0x" + String(repeating: "a", count: 40)
        let b = "0x" + String(repeating: "b", count: 40)
        policy.savePocketConfiguration(wallet(a))
        let original = PairedWorkerConfig(
            workerURL: URL(string: "https://example.org")!, workerId: "worker",
            workerPubEd25519Base64Url: "test", workerPubMlDsa65Base64Url: "test",
            workerPubFingerprint: "test", deviceId: "unit", pocketId: "wallet-a",
            pairedAt: Date(), walletRoute: String(repeating: "1", count: 32)
        )
        policy.savePairedWorker(original)
        policy.activateLocalPanicFreeze(reason: "Local safety")
        policy.markCoordinatorFreezeSynced()
        XCTAssertFalse(policy.savePocketConfiguration(wallet(a.uppercased())))
        XCTAssertEqual(policy.pairedWorker, original)
        XCTAssertTrue(policy.savePocketConfiguration(wallet(b)))
        XCTAssertNil(policy.pairedWorker)
        let reloaded = LocalPolicyStore(storageURL: file)
        XCTAssertEqual(reloaded.pocketConfig?.pocketAddress, b)
        XCTAssertNil(reloaded.pairedWorker)
        XCTAssertTrue(reloaded.isLocallyFrozen)
        XCTAssertFalse(reloaded.state.localFreezeSyncedWithCoordinator)
    }

    @MainActor
    func testOfflinePanicFreezeSucceedsWithoutWorkerAndSurfacesResidualPendingTxs() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        // Configure URLSession that always fails offline
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [AlwaysOfflineURLProtocol.self]
        let offlineSession = URLSession(configuration: config)

        let policyURL = tempDir.appendingPathComponent("policy.json")
        let nonceURL = tempDir.appendingPathComponent("nonces.json")
        let policy = LocalPolicyStore(storageURL: policyURL)
        let nonces = NonceTrackerStore(storageURL: nonceURL)

        // Seed a paired worker and an already-broadcast pending transaction
        policy.savePairedWorker(PairedWorkerConfig(
            workerURL: URL(string: "https://postkey.example.workers.dev")!,
            workerId: "w_test",
            workerPubEd25519Base64Url: "AAAA",
            workerPubMlDsa65Base64Url: "BBBB",
            workerPubFingerprint: "00112233",
            deviceId: "ios-test",
            pocketId: "p_test",
            pairedAt: Date()
        ))
        nonces.recordBroadcastAttempt(
            approvalId: "a_inflight",
            chainId: 84532,
            pocketAddress: "0x9999888877776666555544443333222211110000",
            nonce: 4,
            txHash: "0xdeadbeef0123456789",
            state: .submitted,
            rpcEndpointHost: "sepolia.base.org"
        )

        let container = AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(),
            spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policy,
            nonceTracker: nonces,
            urlSession: offlineSession
        )
        let freezeVM = PanicFreezeViewModel(container: container)

        await freezeVM.triggerPanicFreeze()

        // Layer 1 local freeze MUST be active immediately even though Worker is offline!
        XCTAssertTrue(freezeVM.isLocallyFrozen)
        XCTAssertFalse(freezeVM.isSyncedWithCoordinator)
        XCTAssertTrue(freezeVM.coordinatorSyncStatusMessage?.contains("offline") ?? false)

        // Layer 3 residual risk warning MUST list the already-broadcast pending tx!
        XCTAssertEqual(freezeVM.residualPendingTransactions.count, 1)
        XCTAssertEqual(freezeVM.residualPendingTransactions.first?.txHash, "0xdeadbeef0123456789")

        // Persistence check: fresh store reloads frozen state from disk
        let reloadedPolicy = LocalPolicyStore(storageURL: policyURL)
        XCTAssertTrue(reloadedPolicy.isLocallyFrozen)
    }

    func testNonceTrackerPreventsReuseAndReconcilesConfirmedReceipt() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        await MainActor.run {
            let tracker = NonceTrackerStore(storageURL: tempDir.appendingPathComponent("nonces.json"))
            let pocket = "0x9999888877776666555544443333222211110000"

            XCTAssertEqual(tracker.nextSafeNonce(pocketAddress: pocket, chainId: 84532, rpcPendingNonce: 5), 5)

            tracker.recordBroadcastAttempt(
                approvalId: "a_unknown",
                chainId: 84532,
                pocketAddress: pocket,
                nonce: 5,
                txHash: nil,
                state: .submissionUnknown,
                rpcEndpointHost: "sepolia.base.org"
            )

            // Even if RPC still returns 5, local tracker advances next safe nonce to 6 and flags unresolved pending tx!
            XCTAssertTrue(tracker.hasUnresolvedPendingTx(pocketAddress: pocket, chainId: 84532))
            XCTAssertEqual(tracker.nextSafeNonce(pocketAddress: pocket, chainId: 84532, rpcPendingNonce: 5), 6)

            tracker.markReconciled(approvalId: "a_unknown", newState: .confirmed, txHash: "0x1234")
            XCTAssertFalse(tracker.hasUnresolvedPendingTx(pocketAddress: pocket, chainId: 84532))
            XCTAssertTrue(tracker.residualRiskPendingTxs.isEmpty)
        }
    }

    func testLocalHashChainedAuthLogDetectsTamper() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let logURL = tempDir.appendingPathComponent("auth-log.json")

        try await MainActor.run {
            let bridge = DefaultPostkeyCoreBridge()
            let store = AuthorizationLogStore(coreBridge: bridge, storageURL: logURL)
            let e1 = store.append(eventType: "PAIR", summary: "Paired worker")
            let e2 = store.append(eventType: "APPROVE", approvalId: "a_1", summary: "Approved 10 USDC")
            XCTAssertEqual(e2.prevHashHex, e1.entryHashHex)
            XCTAssertTrue(store.verifyLocalChain())

            // Tamper with stored summary on disk and reload -> chain verification MUST fail!
            let raw = try String(contentsOf: logURL, encoding: .utf8)
            let tampered = raw.replacingOccurrences(of: "Approved 10 USDC", with: "Approved 99999 USDC")
            try tampered.write(to: logURL, atomically: true, encoding: .utf8)

            let reloaded = AuthorizationLogStore(coreBridge: bridge, storageURL: logURL)
            XCTAssertFalse(reloaded.isLocalChainValid)
        }
    }

    @MainActor
    func testInvalidOrUnsignedWorkerEventHeadDoesNotPoisonLastSyncedSeq() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let store = AuthorizationLogStore(
            coreBridge: DefaultPostkeyCoreBridge(),
            storageURL: tempDir.appendingPathComponent("log.json")
        )
        let worker = PairedWorkerConfig(
            workerURL: URL(string: "https://postkey.example.workers.dev")!,
            workerId: "w_01",
            workerPubEd25519Base64Url: WireEncoding.base64UrlEncode(Data(repeating: 0x11, count: 32)),
            workerPubMlDsa65Base64Url: WireEncoding.base64UrlEncode(Data(repeating: 0x22, count: 1952)),
            workerPubFingerprint: "fp",
            deviceId: "ios-1",
            pocketId: "p_1",
            pairedAt: Date()
        )

        // Unsigned high-seq head MUST fail closed AND NOT advance workerHeadStatus!
        let unsignedHigh = WorkerEventHead(seq: 9999, eventHash: String(repeating: "a", count: 64), workerSignature: nil)
        XCTAssertFalse(try store.verifyAndRecordWorkerHead(unsignedHigh, worker: worker))
        XCTAssertNil(store.workerHeadStatus)

        // Forged signature high-seq head MUST fail closed AND NOT advance workerHeadStatus!
        let forgedHigh = WorkerEventHead(
            seq: 9999,
            eventHash: String(repeating: "b", count: 64),
            workerSignature: WireEncoding.base64UrlEncode(Data(repeating: 0x01, count: 3373))
        )
        XCTAssertFalse(try store.verifyAndRecordWorkerHead(forgedHigh, worker: worker))
        XCTAssertNil(store.workerHeadStatus)
    }

    @MainActor
    func testCorruptedLocalPolicyFileFailsClosedFrozenAndPathTraversalRejected() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let corruptURL = tempDir.appendingPathComponent("corrupt-policy.json")
        try Data("{corrupt json".utf8).write(to: corruptURL)

        let store = LocalPolicyStore(storageURL: corruptURL)
        XCTAssertTrue(store.isLocallyFrozen, "Corrupted persisted policy state MUST fail closed into Panic Freeze!")

        XCTAssertNoThrow(try WorkerAPIClient.validatePathSegment("appr_01JABC-123.v1", field: "approval_id"))
        XCTAssertThrowsError(try WorkerAPIClient.validatePathSegment("../freeze", field: "approval_id"))
        XCTAssertThrowsError(try WorkerAPIClient.validatePathSegment("a/b", field: "approval_id"))
        XCTAssertThrowsError(try WorkerAPIClient.validatePathSegment("id?injected=1", field: "approval_id"))
    }
}

private final class AlwaysOfflineURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}
