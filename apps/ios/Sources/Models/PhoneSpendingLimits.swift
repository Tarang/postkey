import Foundation

/// The two editable phone limits, in exact cents. Asset-denominated limits
/// remain independent and cannot be changed by this editor.
struct PhoneSpendingLimits: Equatable, Sendable {
    let dailyCents: Int
    let feeCents: Int
    let requirePrices: Bool

    var dailyUSD: String { Self.usd(dailyCents) }
    var feeUSD: String { Self.usd(feeCents) }

    init?(state: PersistedLocalPolicyState) {
        self.init(dailyUSD: state.spendLimits.rolling24hUsdCap,
                  feeUSD: state.spendLimits.maxFeePerTxUsd,
                  requirePrices: state.requirePriceEstimates == true)
    }

    init?(dailyUSD: String, feeUSD: String, requirePrices: Bool) {
        guard let day = Self.cents(dailyUSD, maximum: CumulativeSpendLimit.default.rolling24hUsdCap),
              let fee = Self.cents(feeUSD, maximum: CumulativeSpendLimit.default.maxFeePerTxUsd) else { return nil }
        dailyCents = day
        feeCents = fee
        self.requirePrices = requirePrices
    }

    static func cents(_ value: String, maximum: String) -> Int? {
        guard let amount = parse(value), let ceiling = parse(maximum),
              amount > 0, amount <= ceiling else { return nil }
        return amount
    }

    /// Both common decimal keys are supported. No grouping, exponents,
    /// signs, or rounding of extra digits in a pasted value.
    private static func parse(_ value: String) -> Int? {
        guard value.utf8.count <= 12 else { return nil }
        let input = value.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: ",", with: ".")
        let parts = input.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count <= 2, (1...3).contains(parts[0].count),
              parts.allSatisfy({ $0.utf8.allSatisfy { (48...57).contains($0) } }),
              let dollars = Int(parts[0]) else { return nil }
        if parts.count == 1 { return dollars * 100 }
        guard (1...2).contains(parts[1].count), let fraction = Int(parts[1]) else { return nil }
        return dollars * 100 + fraction * (parts[1].count == 1 ? 10 : 1)
    }

    private static func usd(_ cents: Int) -> String {
        "\(cents / 100).\(cents % 100 < 10 ? "0" : "")\(cents % 100)"
    }
}

struct SpendingLimitChange: Identifiable, Sendable {
    let id = UUID()
    let wallet: PocketConfiguration
    let previous: PhoneSpendingLimits
    let proposed: PhoneSpendingLimits

    var needsAuthorization: Bool {
        proposed.dailyCents > previous.dailyCents || proposed.feeCents > previous.feeCents ||
            (previous.requirePrices && !proposed.requirePrices)
    }
}

enum SpendingLimitError: LocalizedError, Equatable {
    case staleReview, frozen, notConfirmed, saveFailed

    var errorDescription: String? {
        switch self {
        case .staleReview: "Your wallet or limits changed. Reopen Spending limits to review the latest settings."
        case .frozen: "You can only tighten limits while this wallet is frozen."
        case .notConfirmed: "Biometric confirmation didn’t finish. Your limits are unchanged."
        case .saveFailed: "Couldn’t save to this iPhone. Your previous limits still apply."
        }
    }
}

extension LocalPolicyStore {
    private static let missingPrice = "This iPhone requires USD estimates for both the payment and its network fee. Refresh the request when prices are available."

    private func isMissingRequiredPrice(_ estimate: EstimatedOutcomeSection) -> Bool {
        guard state.requirePriceEstimates == true else { return false }
        return [estimate.spendUsdMicros, estimate.maxFeeUsdMicros].contains { amount in
            guard let amount else { return true }
            return amount.isEmpty || !amount.utf8.allSatisfy { (48...57).contains($0) }
        }
    }

    /// Recheck immediately before signing, including requests opened before a
    /// stricter setting was saved.
    func checkRequiredPrices(_ estimate: EstimatedOutcomeSection) throws {
        if isMissingRequiredPrice(estimate) {
            throw CoreBridgeError.policyHardBlocked([Self.missingPrice])
        }
    }

    func applyingPriceRequirement(to model: ClearSigningDisplayModel) -> ClearSigningDisplayModel {
        guard isMissingRequiredPrice(model.estimated) else { return model }
        var reasons = [String]()
        if case .hardBlock(let previous) = model.policyDecision { reasons = previous }
        if !reasons.contains(Self.missingPrice) { reasons.append(Self.missingPrice) }
        return ClearSigningDisplayModel(
            approvalId: model.approvalId, quoteId: model.quoteId, requestCode: model.requestCode,
            sequence: model.sequence, expiresAt: model.expiresAt, guaranteed: model.guaranteed,
            estimated: model.estimated, untrustedContext: model.untrustedContext,
            policyDecision: .hardBlock(reasons: reasons), verifiedUnsignedPayload: model.verifiedUnsignedPayload,
            executionPayloadFormat: model.executionPayloadFormat
        )
    }
}
