import XCTest
@testable import Postkey

private let testWallet = "0x" + String(repeating: "a", count: 40)
private let signedHash = "0x" + String(repeating: "1", count: 64)
private let bundleHash = "0x" + String(repeating: "2", count: 64)

/// Each test has its own session. No external providers or real signatures.
private final class PaymentRPC: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return fail() }
        var bytes = request.httpBody ?? Data()
        if bytes.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var chunk = [UInt8](repeating: 0, count: 1024)
            while true {
                let n = stream.read(&chunk, maxLength: 1024)
                if n <= 0 { break }
                bytes.append(contentsOf: chunk.prefix(n))
            }
        }
        guard let body = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let method = body["method"] as? String else { return fail() }
        let param = (body["params"] as? [String])?.first
        let mode = url.lastPathComponent
        let response: Any
        switch method {
        case "eth_chainId":
            response = mode == "wrong-chain" ? "0x1" : "0x2105"
        case "eth_sendRawTransaction":
            if mode == "timeout" { return fail() }
            response = mode == "wrong-hash" ? bundleHash : signedHash
        case "eth_getUserOperationReceipt":
            guard param == signedHash, url.host == "bundler.test" else { return fail() }
            response = ["userOpHash": signedHash, "sender": testWallet, "receipt": ["transactionHash": bundleHash]] as [String: Any]
        case "eth_getTransactionReceipt":
            guard url.host == "rpc.test" else { return fail() }
            if mode == "pending" {
                response = NSNull()
            } else if mode.hasPrefix("smart") {
                guard param == bundleHash else { return fail() }
                let topic = "0x" + Keccak256.hashHex(Data("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)".utf8))
                let zero = String(repeating: "0", count: 64)
                let one = String(repeating: "0", count: 63) + "1"
                let sender = "0x" + String(repeating: "0", count: 24) + testWallet.dropFirst(2)
                let log: [String: Any] = [
                    "address": SupportedChain.baseMainnet.entryPointV07,
                    "topics": [topic, mode == "smart-other" ? bundleHash : signedHash, sender, "0x" + zero],
                    "data": "0x" + one + (mode == "smart-failed" ? zero : one) + zero + zero
                ]
                response = ["transactionHash": bundleHash, "status": "0x1", "blockNumber": "0x5", "logs": [log]] as [String: Any]
            } else {
                guard param == signedHash else { return fail() }
                var receipt = [
                    "transactionHash": mode == "mismatch" ? bundleHash : signedHash,
                    "status": "0x1", "blockNumber": "0x5", "from": testWallet
                ]
                if mode == "malformed" { receipt["status"] = nil }
                response = receipt
            }
        case "eth_blockNumber":
            response = mode == "finalized" ? "0x9" : "0x5"
        default:
            return fail()
        }
        guard let json = try? JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 1, "result": response]),
              let http = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil) else { return fail() }
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: json)
        client?.urlProtocolDidFinishLoading(self)
    }

    private func fail() { client?.urlProtocol(self, didFailWithError: URLError(.timedOut)) }
    override func stopLoading() {}
}

@MainActor
final class PaymentLifecycleTests: XCTestCase {
    private func service() -> DirectBroadcastService {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [PaymentRPC.self]
        let session = URLSession(configuration: config)
        return DirectBroadcastService(
            session: session, workerClient: WorkerAPIClient(session: session, coreBridge: DefaultPostkeyCoreBridge())
        )
    }

    private func preferences(_ mode: String) -> RpcPreferences {
        RpcPreferences(customPrimaryRpcByChain: [8453: URL(string: "https://rpc.test/\(mode)")!],
                       customBundlerByChain: [8453: URL(string: "https://bundler.test/\(mode)")!])
    }

    private func wallet(_ mode: PocketMode = .standardEOA) -> PocketConfiguration {
        PocketConfiguration(pocketMode: mode, pocketAddress: testWallet, smartAccountP256PubKeyHex: nil,
                            ledgerBackupOwnerAddress: nil, smartAccountFactoryAddress: nil,
                            smartAccountSaltHex: nil, isBackupVerified: true, createdAt: Date())
    }

    private func send(_ mode: String, using tracker: NonceTrackerStore,
                      validate: @MainActor @Sendable () throws -> Void = {}) async throws -> BroadcastOutcome {
        try await service().broadcastSignedEoaTransaction(
            signedRawTxHex: "0x02", expectedTxHash: signedHash, approvalId: "one", chainId: 8453,
            pocketAddress: testWallet, nonce: 1, rpcPrefs: preferences(mode), nonceTracker: tracker,
            worker: nil, deviceHandle: nil, validateBeforeSend: validate
        )
    }

    private func reconcile(_ mode: String, using tracker: NonceTrackerStore) async {
        await service().reconcilePendingTransactions(
            nonceTracker: tracker, rpcPrefs: preferences(mode), worker: nil, deviceHandle: nil,
            pocket: wallet(mode.hasPrefix("smart") ? .smartAccountP256 : .standardEOA)
        )
    }

    func testTimeoutAndUnexpectedHashKeepExpectedHashAndBlockDuplicateAfterRestart() async throws {
        for mode in ["timeout", "wrong-hash"] {
            let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: file) }
            let result = try await send(mode, using: NonceTrackerStore(storageURL: file))
            guard case .submissionUnknown = result else { return XCTFail("Expected an uncertain submission") }
            let restored = NonceTrackerStore(storageURL: file)
            XCTAssertEqual(restored.residualRiskPendingTxs.first?.txHash, signedHash)
            XCTAssertThrowsError(try restored.checkAvailable(approvalId: "one", chainId: 8453, pocketAddress: testWallet, nonce: 2))
            XCTAssertThrowsError(try restored.checkAvailable(approvalId: "two", chainId: 8453, pocketAddress: testWallet, nonce: 1))
            for bad in ["pending", "malformed", "mismatch", "wrong-chain"] {
                await reconcile(bad, using: restored)
                XCTAssertEqual(restored.pendingRecords.first?.state, .submissionUnknown)
            }
            await reconcile("valid", using: restored)
            XCTAssertEqual(restored.pendingRecords.first?.state, .confirmed)
            await reconcile("finalized", using: restored)
            XCTAssertEqual(restored.pendingRecords.first?.state, .finalized)
            XCTAssertTrue(restored.recordsToCheck(for: testWallet).isEmpty)
        }
    }

    func testWriteAheadRecordSurvivesInterruptionAndRemainsWalletScoped() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let tracker = NonceTrackerStore(storageURL: file)
        try tracker.reserve(approvalId: "one", chainId: 8453, pocketAddress: testWallet, nonce: 1,
                            hash: signedHash, host: "rpc.test", worker: nil)
        XCTAssertTrue(tracker.recordsToCheck(for: testWallet).isEmpty)
        let restored = NonceTrackerStore(storageURL: file)
        XCTAssertEqual(restored.recordsToCheck(for: testWallet).first?.txHash, signedHash)
        XCTAssertTrue(restored.recordsToCheck(for: "0x" + String(repeating: "b", count: 40)).isEmpty)
    }

    func testReadAndWriteFailuresAndOverflowPreventSubmission() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("broken".utf8).write(to: file)
        for url in [file, file.appendingPathComponent("impossible")] {
            let tracker = NonceTrackerStore(storageURL: url)
            XCTAssertThrowsError(try tracker.reserve(approvalId: "one", chainId: 8453, pocketAddress: testWallet,
                                                      nonce: 1, hash: signedHash, host: "rpc.test", worker: nil))
            XCTAssertTrue(tracker.storageUnavailable)
            XCTAssertTrue(tracker.pendingRecords.isEmpty)
        }
        let blank = NonceTrackerStore(storageURL: file.deletingLastPathComponent().appendingPathComponent(UUID().uuidString))
        XCTAssertThrowsError(try blank.checkAvailable(approvalId: "max", chainId: 8453, pocketAddress: testWallet, nonce: .max))
    }

    func testNetworkVerificationAndLateFreezeStopBeforeReservation() async throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let tracker = NonceTrackerStore(storageURL: file)
        do {
            _ = try await send("wrong-chain", using: tracker)
            XCTFail("Unexpected network")
        } catch DirectBroadcastError.networkUnverified {}
        do {
            _ = try await send("valid", using: tracker) { throw CoreBridgeError.panicFrozenOffline }
            XCTFail("Wallet frozen while verifying")
        } catch CoreBridgeError.panicFrozenOffline {}
        XCTAssertTrue(tracker.pendingRecords.isEmpty)
        let outcome = try await send("valid", using: tracker)
        XCTAssertEqual(outcome, .submitted(txHash: signedHash))
        XCTAssertEqual(tracker.pendingRecords.first?.state, .submitted)
    }

    func testSmartAccountChecksIndividualOperationEvenInsideSuccessfulBundle() async throws {
        for (mode, expected) in [("smart-failed", ApprovalState.reverted), ("smart-success", .confirmed)] {
            let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: file) }
            let tracker = NonceTrackerStore(storageURL: file)
            tracker.recordBroadcastAttempt(approvalId: "one", chainId: 8453, pocketAddress: testWallet,
                                           nonce: 1, txHash: signedHash, state: .submitted, rpcEndpointHost: "bundler.test")
            await reconcile("smart-other", using: tracker)
            XCTAssertEqual(tracker.pendingRecords.first?.state, .submitted)
            await reconcile(mode, using: tracker)
            XCTAssertEqual(tracker.pendingRecords.first?.state, expected)
            XCTAssertEqual(tracker.pendingRecords.first?.txHash, signedHash)
            XCTAssertEqual(tracker.report(for: "one")?.transactionHash, bundleHash)
        }
    }
}
