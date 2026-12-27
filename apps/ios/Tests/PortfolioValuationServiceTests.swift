import XCTest
@testable import Postkey

final class PortfolioValuationServiceTests: XCTestCase {
    private static let testRates = #"{"data":{"currency":"USD","rates":{"ETH":"0.0005","POL":"20","USDC":"1.25","USDT":"2","OTHER":"1"}}}"#

    private func service(_ text: String = PortfolioValuationServiceTests.testRates, status: Int = 200, at url: URL? = nil) -> PortfolioValuationService {
        PortfolioValuationService { request in
            XCTAssertEqual(request.url?.absoluteString, "https://api.coinbase.com/v2/exchange-rates?currency=USD")
            XCTAssertEqual(request.httpMethod, "GET")
            XCTAssertEqual(request.allHTTPHeaderFields?.count, 1)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/json")
            XCTAssertNil(request.httpBody)
            XCTAssertTrue((1...5).contains(request.timeoutInterval))
            let actual = try XCTUnwrap(url ?? request.url)
            return (Data(text.utf8), try XCTUnwrap(HTTPURLResponse(url: actual, statusCode: status, httpVersion: nil, headerFields: nil)))
        }
    }

    private func asset(_ symbol: String, _ amount: String?) -> AssetBalance {
        let asset = CanonicalAsset(assetId: symbol, chainId: 137, contractAddress: nil,
                                   decimals: 18, symbol: symbol, issuer: "Test", representation: .native,
                                   transferProfile: .standard)
        return AssetBalance(asset: asset, amount: amount)
    }

    @MainActor
    func testCoinbaseUnitsPerUSDAreDividedAndTotalsUseUnroundedAmounts() async {
        let rates = await service().rates()
        let pol = asset("POL", "23.14")
        let token = asset("USDT0", "0.008")
        let amounts = NetworkBalance(chain: .baseMainnet, assets: [pol, token])
        let estimate = rates.estimate(for: [amounts])
        XCTAssertEqual(estimate.dollars, Decimal(string: "1.161"))
        XCTAssertEqual(estimate.display, "$1.16")
        XCTAssertFalse(estimate.isPartial)
        XCTAssertEqual(pol.amount, "23.14")
        XCTAssertEqual(token.amount, "0.008")
        XCTAssertEqual(rates.dollars(for: asset("ETH", "1")), 2_000)
        XCTAssertEqual(rates.dollars(for: asset("USDC.e", "10")), 8)
        XCTAssertEqual(rates.dollars(for: asset("USDT", "1")), Decimal(string: "0.5"))
        XCTAssertNil(rates.dollars(for: asset("OTHER", "1")))
    }

    @MainActor
    func testTinyHoldingsAndExactZeroRemainDistinct() async {
        let rates = await service().rates()
        let tiny = NetworkBalance(chain: .baseMainnet, assets: [asset("ETH", "0.000000000000000001")])
        let cent = NetworkBalance(chain: .ethereumMainnet, assets: [asset("USDT", "0.02")])
        let empty = NetworkBalance(chain: .arbitrumOne, assets: [asset("ETH", "0")])
        XCTAssertEqual(rates.estimate(for: [tiny]).display, "< $0.01")
        XCTAssertFalse(rates.estimate(for: [tiny]).isZero)
        XCTAssertEqual(rates.estimate(for: [cent]).display, "$0.01")
        XCTAssertTrue(rates.estimate(for: [empty]).isZero)
        XCTAssertEqual(PortfolioRates.unavailable.estimate(for: [empty]).display, "$0.00")
    }

    @MainActor
    func testOnlyKnownPositiveSubtotalsCanBePartial() async {
        let rates = await service().rates()
        let priced = NetworkBalance(chain: .ethereumMainnet, assets: [asset("ETH", "0.5")])
        let missing = NetworkBalance(chain: .baseMainnet, assets: [
            asset("ETH", "0"), asset("USDC", nil), asset("OTHER", "4")
        ])
        let partial = rates.estimate(for: [priced, missing])
        XCTAssertEqual(partial.display, "$1,000.00")
        XCTAssertEqual(partial.missingBalances, 1)
        XCTAssertEqual(partial.missingPrices, 1)
        XCTAssertTrue(partial.isPartial)
        XCTAssertNil(rates.estimate(for: [missing]).display)
        XCTAssertNil(rates.estimate(for: []).display)
        XCTAssertNil(PortfolioRates.unavailable.estimate(for: [priced]).display)
        XCTAssertFalse(PortfolioRates.unavailable.estimate(for: [priced]).isZero)
    }

    @MainActor
    func testMalformedPriceFieldsLeaveValidPricesUsable() async {
        for invalid in ["", "NaN", "-4", "0", "1.2.3", "1foo", "1e100", " 1", String(repeating: "9", count: 50)] {
            let text = #"{"data":{"currency":"USD","rates":{"ETH":"0.0005","POL":"\#(invalid)"}}}"#
            let rates = await service(text).rates()
            XCTAssertNil(rates.dollars(for: asset("POL", "1")))
            XCTAssertEqual(rates.dollars(for: asset("ETH", "1")), 2_000)
        }
    }

    @MainActor
    func testQuoteFailuresCannotBecomeZeroOrAStaleEstimate() async {
        let offline = PortfolioValuationService { _ in throw URLError(.timedOut) }
        for client in [
            offline, service(status: 503), service("invalid"),
            service(Self.testRates.replacingOccurrences(of: "USD\"", with: "EUR\"")),
            service(Self.testRates + String(repeating: " ", count: 65_536)),
            service(at: URL(string: "https://unexpected.example.test/"))
        ] {
            let rates = await client.rates()
            XCTAssertNil(rates.dollars(for: asset("POL", "1")))
            XCTAssertNil(rates.dollars(for: asset("USDT0", "10")))
        }
    }

    @MainActor
    func testTestnetAssetsNeverReceiveMarketValues() async {
        let noRequests = PortfolioValuationService { _ in
            XCTFail("Test networks should never request USD prices.")
            throw URLError(.badURL)
        }
        let skipped = await noRequests.rates(isTestnet: true)
        XCTAssertEqual(skipped, .unavailable)
        let rates = await service().rates()
        let testnet = NetworkBalance(chain: .baseSepolia, assets: [asset("ETH", "2")])
        let mainnet = NetworkBalance(chain: .ethereumMainnet, assets: [asset("ETH", "0.005")])
        XCTAssertNil(rates.estimate(for: [testnet]).display)
        XCTAssertEqual(rates.estimate(for: [mainnet, testnet]).display, "$10.00")
    }
}
