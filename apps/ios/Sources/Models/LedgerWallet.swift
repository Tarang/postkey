import Foundation

/// The signed build selects the chain and factory, never a QR or clipboard.
struct LedgerDeployment: Sendable, Equatable {
    let chain: SupportedChain
    let factory: String
    let token: String
    static let zero = "0x" + String(repeating: "0", count: 40)
    static let zeroSalt = "0x" + String(repeating: "0", count: 64)
    static let current = LedgerDeployment(
        chainID: Bundle.main.object(forInfoDictionaryKey: "PostkeyLedgerChainID") as? String,
        factory: Bundle.main.object(forInfoDictionaryKey: "PostkeyLedgerFactory") as? String
    )

    init?(chainID: String?, factory: String?) {
        guard let chainID, let id = UInt64(chainID), String(id) == chainID,
              [8453, 42161, 84532, 421614].contains(id), let chain = SupportedChain.byChainId(id),
              let factory, let address = PublicAddressCheck.validated(factory),
              address != Self.zero, address.lowercased() != chain.entryPointV07.lowercased(),
              let usdc = CanonicalTokenRegistry.bundledV1.assets.first(where: {
                  $0.chainId == id && $0.symbol == "USDC" && $0.decimals == 6
              })?.contractAddress, usdc.lowercased() != address.lowercased() else { return nil }
        self.chain = chain
        self.factory = address
        self.token = usdc
    }

    func makePocket(publicKey: Data, recovery: String) throws -> PocketConfiguration {
        guard publicKey.count == 64, let owner = PublicAddressCheck.validated(recovery),
              ![Self.zero, factory, token, chain.entryPointV07].contains(where: {
                  $0.lowercased() == owner.lowercased()
              }) else { throw LedgerIssue.invalidOwner }
        let key = WireEncoding.dataToHex(publicKey)
        let account = try SmartAccountCreate2.computeCounterfactualAddress(
            p256PubKeyRaw64Hex: key, backupOwnerAddress: owner,
            factoryAddress: factory, saltHex: Self.zeroSalt, ledgerV2: true
        )
        guard account.lowercased() != owner.lowercased() else { throw LedgerIssue.invalidOwner }
        return PocketConfiguration(
            pocketMode: .smartAccountP256, pocketAddress: account,
            smartAccountP256PubKeyHex: key, ledgerBackupOwnerAddress: owner,
            smartAccountFactoryAddress: factory, smartAccountSaltHex: Self.zeroSalt,
            ledgerChainID: chain.id, isBackupVerified: false, createdAt: Date()
        )
    }

    func setup(for pocket: PocketConfiguration) throws -> LedgerSetup {
        guard pocket.pocketMode == .smartAccountP256, pocket.ledgerChainID == chain.id,
              pocket.smartAccountFactoryAddress == factory, pocket.smartAccountSaltHex == Self.zeroSalt,
              let owner = pocket.ledgerBackupOwnerAddress, let hex = pocket.smartAccountP256PubKeyHex,
              let pub = WireEncoding.hexToData(hex), pub.count == 64,
              try makePocket(publicKey: pub, recovery: owner).pocketAddress == pocket.pocketAddress
        else { throw LedgerIssue.configuration }
        return LedgerSetup(chainId: chain.id, factory: factory, account: pocket.pocketAddress,
                           ownerQx: WireEncoding.dataToHex(Data(pub.prefix(32))),
                           ownerQy: WireEncoding.dataToHex(Data(pub.suffix(32))), recoveryOwner: owner)
    }
}

struct LedgerSetup: Encodable, Sendable {
    let version = "postkey/ledger/v2"
    let chainId: UInt64
    let factory: String
    let account: String
    let ownerQx: String
    let ownerQy: String
    let recoveryOwner: String
    let salt = "0"
    let recoveryDelay = 0

    func json() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try String(decoding: encoder.encode(self), as: UTF8.self)
    }
}

enum LedgerIssue: LocalizedError {
    case configuration, invalidOwner, network, waiting, mismatch, policy, changed, unsupported, limit, fees
    var errorDescription: String? {
        switch self {
        case .configuration: "The Ledger network is unavailable in this build. Keep your existing wallet."
        case .invalidOwner: "Check the Ethereum address shown on your Ledger and paste it again."
        case .network: "Couldn’t check the network. Try again when you have a connection."
        case .waiting: "Waiting for the wallet to be created. Confirm setup on your Ledger and check again."
        case .mismatch: "The on-chain wallet details do not match this iPhone and Ledger. Check the addresses before continuing."
        case .policy: "Payments are paused. Check the freeze, limits and expiry in Ledger controls."
        case .changed: "This request is out of date. Ask for a new payment request."
        case .unsupported: "This wallet can only send USDC on its configured network."
        case .limit: "This payment exceeds the per-payment or remaining 24-hour limit."
        case .fees: "The network fee exceeds the available gas budget. Review it in Ledger controls."
        }
    }
}
