import XCTest
@testable import Postkey

final class LedgerWalletTests: XCTestCase {
    private let factory = "0x1111111111111111111111111111111111111111"
    private let owner = "0x1ed6e200000000000000000000000000000057a9"
    private let x = "f5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e"
    private let y = "fe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd"

    func testPinsAndPublicEnrollment() throws {
        for chain in [nil, "1", "137", "08453", ""] as [String?] {
            XCTAssertNil(LedgerDeployment(chainID: chain, factory: factory))
        }
        XCTAssertNil(LedgerDeployment(chainID: "8453", factory: LedgerDeployment.zero))
        XCTAssertNil(LedgerDeployment(chainID: "8453", factory: nil))
        let config = try XCTUnwrap(LedgerDeployment(chainID: "84532", factory: factory))
        let key = try XCTUnwrap(WireEncoding.hexToData(x + y))
        XCTAssertThrowsError(try config.makePocket(publicKey: key, recovery: factory))
        let pocket = try config.makePocket(publicKey: key, recovery: owner)
        XCTAssertFalse(pocket.isBackupVerified)
        // Computed independently with viem.getCreate2Address and the Foundry v2 artifact.
        XCTAssertEqual(pocket.pocketAddress, "0x10623D21FCAEf0FC09B847699e93d4eE5e7bfdc0")
        let setup = try config.setup(for: pocket)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try setup.json().utf8)) as? [String: Any])
        XCTAssertEqual(Set(json.keys), ["version", "chainId", "factory", "account", "ownerQx", "ownerQy",
                                        "recoveryOwner", "salt", "recoveryDelay"])
        XCTAssertEqual(json["version"] as? String, "postkey/ledger/v2")
        XCTAssertEqual(json["ownerQx"] as? String, "0x" + x)
        let other = try XCTUnwrap(LedgerDeployment(chainID: "8453", factory: factory))
        XCTAssertThrowsError(try other.setup(for: pocket))
    }

    func testSpendingChecksAtBoundary() throws {
        let grant = LedgerAllowance(perPayment: 100, rollingLimit: 200, spent: 120, expiry: 1001,
                                    version: 2, gas: 150, frozen: false, nonce: 12)
        let now = Date(timeIntervalSince1970: 1000)
        XCTAssertFalse(grant.canActivate(now: now.addingTimeInterval(1)))
        try grant.validate(amount: "80", fee: "150", nonce: "12", now: now)
        XCTAssertThrowsError(try grant.validate(amount: "81", fee: "100", nonce: "12", now: now))
        XCTAssertThrowsError(try grant.validate(amount: "80", fee: "151", nonce: "12", now: now))
        XCTAssertThrowsError(try grant.validate(amount: "80", fee: "149", nonce: "11", now: now))
    }

    @MainActor
    func testActivationUsesOneBlockAndConfirmsOwners() async throws {
        let deployment = try XCTUnwrap(LedgerDeployment(chainID: "8453", factory: factory))
        let pocket = try deployment.makePocket(publicKey: XCTUnwrap(WireEncoding.hexToData(x + y)), recovery: owner)
        let setup = try deployment.setup(for: pocket)
        let word: @Sendable (String) -> String = { hex in
            let raw = hex.hasPrefix("0x") ? String(hex.dropFirst(2)) : hex
            return String(repeating: "0", count: 64 - raw.count) + raw.lowercased()
        }
        for mismatch in [false, true] {
            let responses = Dictionary(uniqueKeysWithValues: [
                "accountCreationCodeHash()": word(LedgerBytecode.hash),
                "getAddress(bytes32,bytes32,address,uint64,uint256)": word(setup.account),
                "ACCOUNT_VERSION()": word("2"), "ownerQx()": word(setup.ownerQx), "ownerQy()": word(setup.ownerQy),
                "recoveryOwner()": word(mismatch ? setup.factory : setup.recoveryOwner),
                "ENTRY_POINT()": word(deployment.chain.entryPointV07), "frozen()": word("0"),
                "spendingPolicy()": [deployment.token, "64", "1f4", "ffffffff", "fa", "5"].map(word).joined(),
                "gasRemaining()": word("100"), "getNonce(address,uint192)": word("12")
            ].map { ("0x" + Keccak256.hashHex(Data($0.key.utf8)).prefix(8), "0x" + $0.value) })
            let rpc = WalletBalanceService { request in
                let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
                let reply: String
                switch body["method"] as? String {
                case "eth_chainId": reply = "0x2105"
                case "eth_blockNumber": reply = "0x1234"
                case "eth_call":
                    let params = try XCTUnwrap(body["params"] as? [Any])
                    XCTAssertEqual(params.last as? String, "0x1234")
                    let call = try XCTUnwrap(params.first as? [String: String])
                    let data = try XCTUnwrap(call["data"])
                    reply = try XCTUnwrap(responses[String(data.prefix(10))])
                default: throw URLError(.unsupportedURL)
                }
                let data = try JSONSerialization.data(withJSONObject: [
                    "jsonrpc": "2.0", "id": try XCTUnwrap(body["id"] as? String), "result": reply
                ])
                return (data, try XCTUnwrap(HTTPURLResponse(url: XCTUnwrap(request.url), statusCode: 200,
                                                           httpVersion: nil, headerFields: nil)))
            }
            do {
                let allowance = try await LedgerPolicyReader(deployment: deployment, rpc: rpc).read(pocket)
                XCTAssertFalse(mismatch)
                XCTAssertEqual(allowance.remaining, 250)
                XCTAssertEqual(allowance.nonce, 18)
            } catch LedgerIssue.mismatch { XCTAssertTrue(mismatch) }
        }
    }
}
