import XCTest
@testable import Postkey

final class ConnectionConsentTests: XCTestCase {
    @MainActor
    func testClaimedScreenshotResumesOnlyMatchingPendingRequestAndHidesLateInboxReplies() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ResumedConsentFixture.self]
        let policy = LocalPolicyStore(storageURL: root.appendingPathComponent("policy.json"))
        let spending = SpySpendingKeyStore()
        let container = AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(), spendingStore: spending,
            deviceKeyStore: InMemoryDeviceKeyStore(), policyStore: policy,
            nonceTracker: NonceTrackerStore(storageURL: root.appendingPathComponent("nonce.json")),
            urlSession: URLSession(configuration: config)
        )
        let pin = WireEncoding.base64UrlEncode(Data(repeating: 9, count: 32))
        let worker = PairedWorkerConfig(
            workerURL: URL(string: "https://postkey.test")!, workerId: "test",
            workerPubEd25519Base64Url: "test", workerPubMlDsa65Base64Url: "test",
            workerPubFingerprint: pin, deviceId: "test", pocketId: "test", pairedAt: Date()
        )
        policy.savePocketConfiguration(PocketConfiguration(
            pocketMode: .standardEOA, pocketAddress: "0x0123456789abcdef0123456789abcdef01234567",
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil, smartAccountFactoryAddress: nil,
            smartAccountSaltHex: nil, isBackupVerified: true, createdAt: Date()
        ))
        policy.savePairedWorker(worker)
        let apps = OAuthConsentViewModel(container: container)
        let scanner = PairingViewModel(container: container, consents: apps)
        func code(_ nonce: String) throws -> String {
            let qr = PairingQRPayload(
                v: "postkey/link/v1", workerUrl: worker.workerURL.absoluteString,
                workerId: worker.workerId, pairingNonce: nonce, expiresAt: ResumedConsentFixture.expiry,
                workerPubFingerprint: pin, macKey: WireEncoding.base64UrlEncode(Data(repeating: 8, count: 32))
            )
            return String(decoding: try JSONEncoder().encode(qr), as: UTF8.self)
        }
        await scanner.handleScannedQRString(try code("lnk_" + String(repeating: "b", count: 32)))
        XCTAssertEqual(scanner.step, .scanQR)
        XCTAssertNil(scanner.pendingLink)
        await scanner.handleScannedQRString(try code(ResumedConsentFixture.nonce))
        let review = try XCTUnwrap(scanner.pendingLink)
        XCTAssertEqual(review.verificationCode, "000123")
        XCTAssertNil(scanner.linkedApp)
        XCTAssertEqual(apps.pendingConsents, [review])
        let denied = await scanner.denyLink()
        XCTAssertTrue(denied)
        // The mock still returns the request after denial.
        XCTAssertTrue(apps.pendingConsents.isEmpty)
        let repeated = await apps.decideConsent(review, approve: true)
        XCTAssertFalse(repeated)
        XCTAssertEqual(spending.unwrapCount, 0)
        XCTAssertEqual(spending.signCount, 0)
        XCTAssertEqual(policy.pairedWorker, worker)
    }

    @MainActor
    func testScannerAndAppsAgreeOnExpiredAndIncompleteRequests() {
        let now = Date(timeIntervalSince1970: 100)
        func issue(_ code: String?, expiry: Int64 = 101) -> String? {
            let request = PendingOAuthConsentDTO(consentId: ResumedConsentFixture.nonce, clientId: "test",
                clientName: "Example", redirectUri: "https://example.test/callback", scopes: ["portfolio:read"],
                verificationCode: code, createdAt: nil, requestedAt: nil, expiresAt: expiry)
            return OAuthConsentViewModel.approvalIssue(request, now: now)
        }
        XCTAssertNil(issue("000123"))
        XCTAssertNotNil(issue("000123", expiry: 100))
        XCTAssertNotNil(issue("12345"))
        XCTAssertNotNil(issue(nil))
    }
}

private final class ResumedConsentFixture: URLProtocol {
    static let expiry = Int64(Date().timeIntervalSince1970) + 300
    static let nonce = "lnk_" + String(repeating: "a", count: 32)

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, request.value(forHTTPHeaderField: "X-Postkey-Signature") != nil else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let status: Int
        let body: String
        switch (request.httpMethod, url.path) {
        case ("POST", "/v1/device/links"):
            status = 409
            body = #"{"error":{"code":"LINK_CLAIMED","message":"Already scanned"}}"#
        case ("GET", "/v1/device/inbox"):
            status = 200
            body = """
            {"frozen":false,"pending_approvals":[],"pending_consents":[{
              "consent_id":"\(Self.nonce)","client_id":"test","client_name":"Example",
              "redirect_uri":"https://example.test/callback","scopes":["portfolio:read"],
              "verification_code":"000123","expires_at":\(Self.expiry)}]}
            """
        case ("POST", "/v1/device/oauth/consents/\(Self.nonce)/decision"):
            status = 200
            body = "{}"
        default:
            client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
            return
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
