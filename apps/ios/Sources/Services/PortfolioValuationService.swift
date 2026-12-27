import Foundation

/// Display estimates only. Never used for approval, signing or spending limits.
struct PortfolioEstimate: Equatable, Sendable {
    let dollars: Decimal?
    let missingBalances: Int
    let missingPrices: Int

    var isPartial: Bool { missingBalances > 0 || missingPrices > 0 }
    var isZero: Bool { dollars == 0 && !isPartial }
    var display: String? { dollars.map(Self.formatUSD) }

    static func formatUSD(_ value: Decimal) -> String {
        if value > 0, value < Decimal(1) / 100 { return "< $0.01" }
        return value.formatted(.currency(code: "USD").locale(Locale(identifier: "en_US")))
    }
}

struct PortfolioRates: Sendable, Equatable {
    static let unavailable = PortfolioRates(unitsPerDollar: [:])
    fileprivate let unitsPerDollar: [String: Decimal]

    /// The provider quotes units per one USD. Apply reference prices only to
    /// the exact symbols in the app’s fixed registry. Never assume a $1 peg.
    func dollars(for balance: AssetBalance) -> Decimal? {
        guard let amount = balance.amount else { return nil }
        if amount == "0" { return 0 }
        let symbol: String
        switch balance.asset.symbol {
        case "USDC.e": symbol = "USDC"
        case "USDT0": symbol = "USDT"
        default: symbol = balance.asset.symbol
        }
        guard let rate = unitsPerDollar[symbol], let quantity = Self.positiveDecimal(amount) else { return nil }
        let value = quantity / rate
        return value.isFinite && value > 0 ? value : nil
    }

    func estimate(for networks: [NetworkBalance]) -> PortfolioEstimate {
        var sum = Decimal.zero
        var count = 0
        var missingBalances = 0
        var missingPrices = 0
        for network in networks where !network.chain.isTestnet {
            for asset in network.assets {
                guard asset.amount != nil else {
                    missingBalances += 1
                    continue
                }
                guard let value = dollars(for: asset) else {
                    missingPrices += 1
                    continue
                }
                sum += value
                count += 1
            }
        }
        // A zero subtotal with any missing row would look like an empty wallet.
        let complete = missingBalances == 0 && missingPrices == 0
        let usable = count > 0 && sum.isFinite && (complete || sum > 0)
        return PortfolioEstimate(dollars: usable ? sum : nil, missingBalances: missingBalances, missingPrices: missingPrices)
    }

    fileprivate static func positiveDecimal(_ text: String) -> Decimal? {
        // Decimal(string:) can accept valid prefixes of malformed strings.
        guard (1...39).contains(text.utf8.count),
              text.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }),
              text.split(separator: ".", omittingEmptySubsequences: false).count <= 2,
              !text.hasPrefix("."), !text.hasSuffix("."),
              let number = Decimal(string: text, locale: Locale(identifier: "en_US_POSIX")),
              number.isFinite, number > 0 else { return nil }
        return number
    }
}

/// One fixed GET per user-initiated check. The request conveys no wallet
/// address, holdings, token selection, credentials or device identifiers.
/// https://docs.cdp.coinbase.com/coinbase-app/track-apis/exchange-rates
struct PortfolioValuationService: Sendable {
    private static let url = URL(string: "https://api.coinbase.com/v2/exchange-rates?currency=USD")!
    private static let session = WorkerAPIClient.makeHardenedNoRedirectSession()
    private static let maximumBytes = 65_536
    private let fetch: @Sendable (URLRequest) async throws -> (Data, URLResponse)

    init(fetch: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse) = { request in
        let (bytes, response) = try await PortfolioValuationService.session.bytes(for: request)
        guard response.expectedContentLength <= PortfolioValuationService.maximumBytes else {
            throw URLError(.dataLengthExceedsMaximum)
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < PortfolioValuationService.maximumBytes else {
                throw URLError(.dataLengthExceedsMaximum)
            }
            data.append(byte)
        }
        return (data, response)
    }) {
        self.fetch = fetch
    }

    func rates(isTestnet: Bool = false) async -> PortfolioRates {
        guard !isTestnet, !Task.isCancelled else { return .unavailable }
        var request = URLRequest(url: Self.url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 4)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        guard let (body, response) = try? await fetch(request),
              !Task.isCancelled, (response as? HTTPURLResponse)?.statusCode == 200,
              response.url == Self.url, body.count <= Self.maximumBytes,
              let envelope = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let data = envelope["data"] as? [String: Any], data["currency"] as? String == "USD",
              let rates = data["rates"] as? [String: Any] else { return .unavailable }
        var units: [String: Decimal] = [:]
        for symbol in ["ETH", "POL", "USDC", "USDT"] {
            if let rate = rates[symbol] as? String {
                units[symbol] = PortfolioRates.positiveDecimal(rate)
            }
        }
        return PortfolioRates(unitsPerDollar: units)
    }
}
