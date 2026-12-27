#if POSTKEY_CORE_FFI_LINKED && targetEnvironment(simulator)
import XCTest
import CryptoKit
@testable import Postkey

// Only the simulator can run this. The browser and Grok are represented by a client
// fixture. Device identity, wallet proofs, inbox and consent use the real linked app.
@MainActor
final class WorkerJourneySmokeTests: XCTestCase {
    func testConnectFromGrokBot() async throws {
        guard let local = ProcessInfo.processInfo.environment["POSTKEY_SMOKE_ORIGIN"] else {
            throw XCTSkip("Run node scripts/test-ios-worker.mjs <simulator UDID> to start the isolated local Worker.")
        }
        guard let origin = URL(string: local), let port = origin.port, local == "https://127.0.0.1:\(port)" else {
            return XCTFail("Only the isolated loopback Worker is allowed")
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let cert = try XCTUnwrap(ProcessInfo.processInfo.environment["POSTKEY_SMOKE_CERT"])
        let session = URLSession(configuration: .ephemeral, delegate: try LocalWorkerTLS(cert), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (_, health) = try await session.data(from: origin.appending(path: "health"))
        XCTAssertEqual((health as? HTTPURLResponse)?.statusCode, 200)
        let spending = SpySpendingKeyStore()
        let container = AppContainer(
            coreBridge: try UniFFIPostkeyCoreBridge(),
            spendingStore: spending, deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: LocalPolicyStore(storageURL: root.appendingPathComponent("policy.json")),
            nonceTracker: NonceTrackerStore(storageURL: root.appendingPathComponent("nonce.json")),
            urlSession: session
        )
        let passphrase = UUID().uuidString
        let onboarding = OnboardingViewModel(container: container)
        onboarding.recoveryPassphrase = passphrase
        onboarding.confirmPassphrase = passphrase
        await onboarding.createStandardPocket()
        XCTAssertNil(onboarding.errorMessage)
        let backup = try XCTUnwrap(onboarding.generatedRecoveryKitJson)
        onboarding.verificationReentryPassphrase = passphrase
        await onboarding.verifyBackupBeforeFunding(overrideKitJson: backup)
        XCTAssertNil(onboarding.errorMessage)
        XCTAssertTrue(container.policyStore.pocketConfig?.isBackupVerified == true)

        // Each scan starts a fresh browser request. The second must reuse the
        // already linked wallet without running device registration again.
        try await connect(origin: origin, session: session, container: container, expectedGrants: 1)
        let worker = try XCTUnwrap(container.policyStore.pairedWorker)
        XCTAssertEqual(spending.unwrapCount, 1)
        try await connect(origin: origin, session: session, container: container, expectedGrants: 2)
        XCTAssertEqual(container.policyStore.pairedWorker, worker)
        XCTAssertEqual(spending.unwrapCount, 1, "Only the initial link should unlock the spending key.")
        XCTAssertEqual(spending.signCount, 0)

        // A second wallet must get its own route and app grant. Switching
        // back must not re-register or point the original session elsewhere.
        let keyStore = SpySpendingKeyStore()
        let secondCore = try UniFFIPostkeyCoreBridge()
        let profiles = LedgerProfile(primary: container, policyURL: root.appending(path: "ledger/policy.json"),
            storageDirectory: root.appending(path: "profiles"),
            makeStandard: { _, policy in
                AppContainer(coreBridge: secondCore, spendingStore: keyStore, deviceKeyStore: InMemoryDeviceKeyStore(),
                             policyStore: policy, nonceTracker: NonceTrackerStore(storageURL: root.appending(path: "nonce2")),
                             urlSession: session)
            })
        XCTAssertTrue(profiles.addStandard(name: "Second account"))
        let second = profiles.container
        XCTAssertNil(second.policyStore.pairedWorker)
        // Public BIP-39 test vector, second EVM account, no live wallet.
        let imported = try AccountImport.preview(core: secondCore, words: String(repeating: "abandon ", count: 23) + "art", account: 2)
        XCTAssertEqual(imported.address.lowercased(), "0xf785bd075874b8423d3583728a981399f31e95aa")
        XCTAssertNil(second.policyStore.pocketConfig)
        try await imported.save(into: second)
        try await connect(origin: origin, session: session, container: second, expectedGrants: 1)
        let other = try XCTUnwrap(second.policyStore.pairedWorker)
        XCTAssertNotEqual(other.walletRoute, worker.walletRoute)
        XCTAssertNotEqual(other.deviceId, worker.deviceId)
        XCTAssertTrue(profiles.switchToPrimary())
        XCTAssertTrue(profiles.container === container)
        XCTAssertEqual(container.policyStore.pairedWorker, worker)
        try await connect(origin: origin, session: session, container: container, expectedGrants: 3)
        XCTAssertEqual(keyStore.unwrapCount, 1)
        XCTAssertEqual(keyStore.signCount, 0)
        XCTAssertEqual(spending.unwrapCount, 1)
        XCTAssertEqual(spending.signCount, 0)
    }

    private func connect(origin: URL, session: URLSession, container: AppContainer, expectedGrants: Int) async throws {
        let first = expectedGrants == 1
        func send(_ request: URLRequest, expected: Int = 200) async throws -> [String: Any] {
            var request = request
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            let (data, response) = try await session.data(for: request)
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, expected, request.url?.path ?? "missing path")
            return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        }

        // Local MCP client. Do not connect to the callback domain.
        let clientID = "https://cursor.com/oauth/mcp-client.json"
        let callback = "https://www.cursor.com/bot/mcp/oauth/callback"
        let verifier = UUID().uuidString + UUID().uuidString
        let challenge = WireEncoding.base64UrlEncode(Data(SHA256.hash(data: Data(verifier.utf8))))
        let authorize = origin.appending(path: "oauth/authorize").appending(queryItems: [
            URLQueryItem(name: "client_id", value: clientID), URLQueryItem(name: "redirect_uri", value: callback),
            URLQueryItem(name: "response_type", value: "code"), URLQueryItem(name: "state", value: "sim"),
            URLQueryItem(name: "code_challenge", value: challenge), URLQueryItem(name: "code_challenge_method", value: "S256")
        ])
        // Consume the exact pairing object served to the browser. No legacy
        // setup file or pairing key is provided to the test app by the harness.
        let pending = try await send(URLRequest(url: authorize), expected: 202)
        let payload = try XCTUnwrap(pending["pairing"] as? [String: Any])
        let raw = try JSONSerialization.data(withJSONObject: payload)
        let qr = try JSONDecoder().decode(PairingQRPayload.self, from: raw)
        let id = try XCTUnwrap(pending["consent_id"] as? String)
        let comparison = try XCTUnwrap(pending["verification_code"] as? String)
        XCTAssertNotNil(comparison.range(of: "^[0-9]{6}$", options: .regularExpression))
        XCTAssertEqual(qr.v, "postkey/link/v1")
        XCTAssertEqual(qr.pairingNonce, id)
        guard qr.workerUrl == origin.absoluteString else { return XCTFail("Unexpected link origin") }

        let pairing = PairingViewModel(container: container)
        await pairing.handleScannedQRString(String(decoding: raw, as: UTF8.self))
        let consent = try XCTUnwrap(pairing.pendingLink, pairing.errorMessage ?? "No connection to review")
        XCTAssertEqual(consent.clientName, "Cursor")
        XCTAssertEqual(consent.clientId, clientID)
        XCTAssertEqual(consent.redirectUri, callback)
        XCTAssertEqual(consent.verificationCode, comparison)
        switch (first, pairing.step) {
        case (true, .awaitingCommitmentConfirmation), (false, .reviewLink): break
        default: return XCTFail("Expected first-time linking or a repeat scan for the same wallet")
        }
        await pairing.confirmCommitmentAndActivate()
        container.inboxService.stopSync()
        guard case .paired(let worker) = pairing.step else {
            return XCTFail(pairing.errorMessage ?? "No pairing result")
        }
        XCTAssertNil(pairing.errorMessage)
        XCTAssertNotNil(pairing.linkedApp)
        if first { XCTAssertEqual(worker.walletRoute, try XCTUnwrap(qr.walletRoute)) }
        let apps = OAuthConsentViewModel(container: container)
        XCTAssertEqual(apps.mcpServerURLString, origin.absoluteString + "/mcp")
        await container.refreshInboxNow()
        XCTAssertNil(container.inboxService.lastSyncError)
        XCTAssertTrue(apps.pendingConsents.isEmpty, "Confirmation should also grant app access")

        // The browser claims the code with its private polling credential.
        // The delegate stops the redirect before it leaves this test session.
        var browser = URLRequest(url: origin.appending(path: "oauth/authorize/poll").appending(queryItems: [
            URLQueryItem(name: "consent_id", value: id)
        ]))
        browser.setValue("text/html", forHTTPHeaderField: "Accept")
        browser.setValue(try XCTUnwrap(pending["poll_secret"] as? String), forHTTPHeaderField: "X-Postkey-Consent-Poll")
        let (_, redirect) = try await session.data(for: browser)
        let redirectHTTP = try XCTUnwrap(redirect as? HTTPURLResponse)
        XCTAssertEqual(redirectHTTP.statusCode, 302)
        let location = try XCTUnwrap(redirectHTTP.value(forHTTPHeaderField: "Location"))
        XCTAssertTrue(location.hasPrefix(callback + "?"))
        let args = try XCTUnwrap(URLComponents(string: location)?.queryItems)
        XCTAssertEqual(args.first(where: { $0.name == "state" })?.value, "sim")
        let code = try XCTUnwrap(args.first(where: { $0.name == "code" })?.value)

        var exchange = URLRequest(url: origin.appending(path: "oauth/token"))
        exchange.httpMethod = "POST"
        exchange.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var params = URLComponents()
        params.queryItems = [
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "code", value: code), URLQueryItem(name: "code_verifier", value: verifier),
            URLQueryItem(name: "client_id", value: clientID), URLQueryItem(name: "redirect_uri", value: callback)
        ]
        exchange.httpBody = Data(try XCTUnwrap(params.percentEncodedQuery).utf8)
        let credentials = try await send(exchange)
        let token = try XCTUnwrap(credentials["access_token"] as? String)
        var tools = URLRequest(url: origin.appending(path: "mcp"))
        tools.httpMethod = "POST"
        tools.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        tools.setValue("application/json", forHTTPHeaderField: "Content-Type")
        tools.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#.utf8)
        let result = try await send(tools)
        let toolList = try XCTUnwrap((result["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        XCTAssertTrue(toolList.contains { $0["name"] as? String == "wallet_portfolio" })
        tools.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wallet_portfolio","arguments":{"chain":"polygon"}}}"#.utf8)
        let reply = try await send(tools)
        let portfolio = try XCTUnwrap((reply["result"] as? [String: Any])?["structuredContent"] as? [String: Any])
        XCTAssertEqual(portfolio["pocket_address"] as? String, container.policyStore.pocketConfig?.pocketAddress.lowercased())
        XCTAssertEqual(portfolio["status"] as? String, "available")
        let polygon = try XCTUnwrap((portfolio["chains"] as? [[String: Any]])?.first)
        XCTAssertEqual(polygon["chain_id"] as? Int, 137)
        XCTAssertEqual(polygon["read_only"] as? Bool, true)
        XCTAssertEqual((polygon["native"] as? [String: Any])?["balance"] as? String, "1")
        let usdt = try XCTUnwrap((polygon["tokens"] as? [[String: Any]])?.first)
        XCTAssertEqual(usdt["symbol"] as? String, "USDT0")
        XCTAssertEqual(usdt["balance"] as? String, "0.000007")
        await apps.refreshTokens()
        XCTAssertNil(apps.errorMessage)
        XCTAssertEqual(apps.activeConnectedAgents.first?.effectiveClientId, clientID)
        XCTAssertEqual(apps.activeConnectedAgents.first?.label, "Grok Bot (Cursor)")
        XCTAssertEqual(apps.activeConnectedAgents.count, expectedGrants)
    }
}

// Trust only this test run's ephemeral local certificate. Never install it in the
// system keychain, and never permit a redirect to an external client.
private final class LocalWorkerTLS: NSObject, URLSessionTaskDelegate, Sendable {
    let pinnedDER: Data
    init(_ base64: String) throws {
        pinnedDER = try XCTUnwrap(Data(base64Encoded: base64))
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let protection = challenge.protectionSpace
        guard protection.host == "127.0.0.1", protection.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = protection.serverTrust,
              let anchor = SecCertificateCreateWithData(nil, pinnedDER as CFData),
              SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
#endif
