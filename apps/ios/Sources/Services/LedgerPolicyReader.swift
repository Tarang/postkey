import Foundation

struct LedgerAllowance: Sendable, Equatable {
    let perPayment: UInt64
    let rollingLimit: UInt64
    let spent: UInt64
    let expiry: UInt64
    let version: UInt64
    let gas: UInt64
    let frozen: Bool
    let nonce: UInt64
    var remaining: UInt64 { rollingLimit > spent ? rollingLimit - spent : 0 }
    var expiresAt: Date { Date(timeIntervalSince1970: TimeInterval(expiry)) }

    func canActivate(now: Date = .now) -> Bool {
        !frozen && version > 0 && expiresAt > now && perPayment > 0 && gas > 0
    }

    func validate(amount: String, fee: String, nonce: String, now: Date = .now) throws {
        guard canActivate(now: now) else { throw LedgerIssue.policy }
        guard nonce == String(self.nonce) else { throw LedgerIssue.changed }
        guard let units = UInt64(amount), units > 0, units <= min(perPayment, remaining) else { throw LedgerIssue.limit }
        guard let fee = UInt64(fee), fee > 0, fee <= min(gas, 10_000_000_000_000_000) else { throw LedgerIssue.fees }
    }
}

/// Check a single block directly with a network provider before a phone signature.
struct LedgerPolicyReader: Sendable {
    let deployment: LedgerDeployment?
    let rpc: WalletBalanceService

    init(deployment: LedgerDeployment? = .current, rpc: WalletBalanceService = WalletBalanceService()) {
        self.deployment = deployment
        self.rpc = rpc
    }

    func validatePayment(pocket: PocketConfiguration, model: ClearSigningDisplayModel) async throws {
        guard let deployment, pocket.isBackupVerified,
              case let .erc20Transfer(chain, asset, _, amount, _, fee, _) = model.guaranteed.intent,
              chain == deployment.chain.id, chain == model.guaranteed.chainId,
              asset.chainId == chain, asset.contractAddress?.lowercased() == deployment.token.lowercased(),
              asset.decimals == 6 else { throw LedgerIssue.unsupported }
        struct Operation: Decodable { let nonce: String }
        let op = try JSONDecoder().decode(Operation.self, from: model.verifiedUnsignedPayload)
        let current = try await read(pocket)
        try current.validate(amount: amount, fee: fee, nonce: op.nonce)
    }

    func read(_ pocket: PocketConfiguration) async throws -> LedgerAllowance {
        guard let deployment else { throw LedgerIssue.configuration }
        let setup = try deployment.setup(for: pocket)
        let chain = deployment.chain
        guard case let .success(url) = await rpc.verifiedEndpoint(chain, RpcPreferences()),
              let block = await rpc.rpc(url, method: "eth_blockNumber", params: []),
              block.hasPrefix("0x"), let height = UInt64(block.dropFirst(2), radix: 16), height > 0
        else { throw LedgerIssue.network }
        let reader = LedgerBlock(url: url, block: block, rpc: rpc)
        return try await reader.inspect(setup, usdc: deployment.token)
    }
}

private struct LedgerBlock: Sendable {
    let url: URL
    let block: String
    let rpc: WalletBalanceService

    func call(_ target: String, _ signature: String, _ args: String = "", words: Int = 1) async throws -> [String] {
        let payload = "0x" + Keccak256.hashHex(Data(signature.utf8)).prefix(8) + args
        guard let raw = await rpc.rpc(url, method: "eth_call", params: [["to": target, "data": payload], block]),
              raw.hasPrefix("0x"), raw.utf8.count == 2 + 64 * words,
              raw.dropFirst(2).allSatisfy({ $0.isASCII && $0.isHexDigit })
        else { throw LedgerIssue.network }
        return (0..<words).map { String(raw.dropFirst(2 + 64 * $0).prefix(64)).lowercased() }
    }

    func inspect(_ setup: LedgerSetup, usdc: String) async throws -> LedgerAllowance {
        func word(_ hex: String) -> String {
            let value = hex.dropFirst(2).lowercased()
            return String(repeating: "0", count: 64 - value.count) + value
        }
        let target = setup.account
        let ep = SmartAccountCreate2.canonicalEntryPointV07
        let owner = word(setup.recoveryOwner)
        let x = word(setup.ownerQx), y = word(setup.ownerQy)
        let empty = String(repeating: "0", count: 64)
        async let hash = call(setup.factory, "accountCreationCodeHash()")
        async let predicted = call(setup.factory, "getAddress(bytes32,bytes32,address,uint64,uint256)",
                                   x + y + owner + empty + empty)
        guard try await hash[0] == word(LedgerBytecode.hash),
              try await predicted[0] == word(target) else { throw LedgerIssue.mismatch }
        // An undeployed address returns a successful call with empty output.
        let selector = "0x" + Keccak256.hashHex(Data("ACCOUNT_VERSION()".utf8)).prefix(8)
        guard let version = await rpc.rpc(url, method: "eth_call", params: [["to": target, "data": selector], block])
        else { throw LedgerIssue.network }
        if version == "0x" { throw LedgerIssue.waiting }
        guard version == "0x" + word("0x2") else { throw LedgerIssue.mismatch }
        async let actualX = call(target, "ownerQx()")
        async let actualY = call(target, "ownerQy()")
        async let recovery = call(target, "recoveryOwner()")
        async let entry = call(target, "ENTRY_POINT()")
        guard try await actualX[0] == x, try await actualY[0] == y,
              try await recovery[0] == owner, try await entry[0] == word(ep)
        else { throw LedgerIssue.mismatch }
        async let policy = call(target, "spendingPolicy()", words: 6)
        async let freeze = call(target, "frozen()")
        async let budget = call(target, "gasRemaining()")
        async let sequence = call(ep, "getNonce(address,uint192)", word(target) + empty)
        let fields = try await policy
        guard let single = UInt64(fields[1], radix: 16), let limit = UInt64(fields[2], radix: 16),
              let expiry = UInt64(fields[3], radix: 16), let spent = UInt64(fields[4], radix: 16),
              let revision = UInt64(fields[5], radix: 16), let gas = UInt64(try await budget[0], radix: 16),
              let nonce = UInt64(try await sequence[0], radix: 16),
              let isFrozen = UInt64(try await freeze[0], radix: 16), isFrozen <= 1, limit >= single,
              fields[0] == word(usdc) || (fields[0] == empty && expiry == 0)
        else { throw LedgerIssue.mismatch }
        return LedgerAllowance(perPayment: single, rollingLimit: limit, spent: spent,
                               expiry: expiry, version: revision, gas: gas, frozen: isFrozen == 1, nonce: nonce)
    }
}
