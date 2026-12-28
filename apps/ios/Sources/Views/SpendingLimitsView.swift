import SwiftUI
import LocalAuthentication

struct SpendingLimitsView: View {
    let container: AppContainer
    private let wallet: PocketConfiguration?
    @State private var saved: PhoneSpendingLimits?
    @State private var daily: String
    @State private var fee: String
    @State private var requirePrices: Bool
    @State private var review: SpendingLimitChange?
    @State private var didSave = false
    @FocusState private var focused: Field?

    private enum Field { case daily, fee }

    init(container: AppContainer) {
        self.container = container
        let state = container.policyStore.state
        wallet = state.pocketConfig
        let limits = PhoneSpendingLimits(state: state)
        _saved = State(initialValue: limits)
        _daily = State(initialValue: limits?.dailyUSD ?? "")
        _fee = State(initialValue: limits?.feeUSD ?? "")
        _requirePrices = State(initialValue: limits?.requirePrices ?? false)
    }

    private var draft: PhoneSpendingLimits? {
        PhoneSpendingLimits(dailyUSD: daily, feeUSD: fee, requirePrices: requirePrices)
    }

    var body: some View {
        Group {
            if let saved, let wallet {
                AdaptiveColumns {
                    PostkeyHeading("On this iPhone", subtitle: "These limits apply across all connected apps. You still approve every payment.")
                    usage(saved)
                    if wallet.pocketMode == .smartAccountP256 {
                        Label("Any limits set with Ledger still apply. This screen can’t change them.", systemImage: "lock.shield")
                            .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                    }
                } detail: {
                    PostkeyCard {
                        amount("Payments in 24 hours", value: $daily, field: .daily,
                               maximum: CumulativeSpendLimit.default.rolling24hUsdCap)
                        Divider()
                        amount("Network fee per payment", value: $fee, field: .fee,
                               maximum: CumulativeSpendLimit.default.maxFeePerTxUsd)
                        Divider()
                        Toggle("Require USD estimates", isOn: $requirePrices)
                            .font(.headline)
                            .tint(PostkeyTheme.emerald)
                        Text(requirePrices
                             ? "Block a payment if Postkey can’t estimate its value or its network fee in USD."
                             : "If a price is missing, the corresponding USD limit can’t be checked. Token and ETH fee limits still apply.")
                            .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if didSave, draft == saved {
                        PostkeyBanner(.success, title: "Limits saved to this iPhone")
                    }
                    VStack(spacing: 6) {
                        PostkeyPrimaryButton("Review changes") {
                            focused = nil
                            guard let draft, draft != saved else { return }
                            review = SpendingLimitChange(wallet: wallet, previous: saved, proposed: draft)
                        }
                        .disabled(draft == nil || draft == saved)
                        Button("Use default amounts") {
                            focused = nil
                            daily = CumulativeSpendLimit.default.rolling24hUsdCap
                            fee = CumulativeSpendLimit.default.maxFeePerTxUsd
                        }
                        .foregroundStyle(PostkeyTheme.accent)
                        .font(.subheadline.bold())
                        .frame(minHeight: 44)
                    }
                }
            } else {
                ContentUnavailableView("Limits unavailable", systemImage: "lock.shield",
                                       description: Text("Open your wallet to check its current limits."))
            }
        }
        .navigationTitle("Spending limits")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Done") { focused = nil }
            }
        }
        .sheet(item: $review) { change in
            SpendingLimitReview(container: container, change: change) {
                saved = change.proposed
                daily = change.proposed.dailyUSD
                fee = change.proposed.feeUSD
                didSave = true
                review = nil
            }
        }
        .onChange(of: draft) { _, newValue in
            if newValue != saved { didSave = false }
        }
    }

    private func amount(_ label: String, value: Binding<String>, field: Field, maximum: String) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(label).font(.headline)
            HStack {
                Text("USD").font(.subheadline.weight(.medium)).foregroundStyle(PostkeyTheme.textSecondary)
                TextField("0.00", text: value)
                    .focused($focused, equals: field)
                    .keyboardType(.decimalPad)
                    .multilineTextAlignment(.trailing)
                    .font(.title2.weight(.semibold).monospacedDigit())
                    .accessibilityLabel("\(label) in US dollars")
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 14))
            let valid = PhoneSpendingLimits.cents(value.wrappedValue, maximum: maximum) != nil
            Text(valid ? "Up to $\(maximum)" : "Enter $0.01 to $\(maximum) with up to two decimal places.")
                .font(.footnote)
                .foregroundStyle(valid ? PostkeyTheme.textSecondary : PostkeyTheme.coral)
        }
    }

    private func usage(_ saved: PhoneSpendingLimits) -> some View {
        TimelineView(.periodic(from: .now, by: 60)) { context in
            let recent = container.policyStore.state.spendHistory.filter {
                $0.timestamp >= context.date.addingTimeInterval(-86_400)
            }
            let amounts = recent.compactMap { $0.usdEstimate.flatMap(RustFfiCodecs.decimalUsdToMicrosString).flatMap(Double.init) }
            let spent = amounts.reduce(0, +) / 1_000_000
            let limit = Double(saved.dailyCents) / 100
            PostkeyCard {
                Label("Last 24 hours", systemImage: "clock")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(PostkeyTheme.textSecondary)
                Text(spent, format: .currency(code: "USD"))
                    .font(.largeTitle.bold().monospacedDigit())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                ProgressView(value: min(spent, limit), total: limit)
                    .tint(PostkeyTheme.accent)
                    .accessibilityHidden(true)
                Text("Counted toward your $\(saved.dailyUSD) limit. Each payment drops off after 24 hours.")
                if amounts.count < recent.count {
                    Text("Payments without a USD estimate are excluded.").foregroundStyle(PostkeyTheme.amber)
                }
            }
            .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            .accessibilityElement(children: .combine)
            .privacySensitive()
        }
    }
}

private struct SpendingLimitReview: View {
    let container: AppContainer
    let change: SpendingLimitChange
    let onSave: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            AdaptiveColumns {
                PostkeyIcon("slider.horizontal.3")
                PostkeyHeading("Review limits", subtitle: "Your payment history stays the same. New limits take effect as soon as you save.")
                if change.needsAuthorization {
                    Text("To raise a limit or turn off required estimates, confirm with \(container.biometricRecovery.biometryDisplayName).")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
            } detail: {
                PostkeyCard {
                    let before = change.previous
                    let after = change.proposed
                    if before.dailyCents != after.dailyCents {
                        difference("Payments in 24 hours", "$" + before.dailyUSD, "$" + after.dailyUSD)
                    }
                    if before.feeCents != after.feeCents {
                        difference("Fee per payment", "$" + before.feeUSD, "$" + after.feeUSD)
                    }
                    if before.requirePrices != after.requirePrices {
                        difference("USD estimates", before.requirePrices ? "Required" : "Optional",
                                   after.requirePrices ? "Required" : "Optional")
                    }
                }
                if let error { PostkeyBanner(.error, title: error) }
                PostkeyPrimaryButton("Save limits", icon: "checkmark", isLoading: busy) {
                    busy = true
                    error = nil
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(busy)
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .task(id: busy) {
            guard busy else { return }
            defer { busy = false }
            do {
                try await container.policyStore.updateSpendLimits(change) {
                    let manager = container.biometricRecovery
                    manager.refreshBiometryCapability()
                    guard !manager.isSigningBlockedByBiometry else { return false }
                    let context = LAContext()
                    context.touchIDAuthenticationAllowableReuseDuration = 0
                    context.localizedFallbackTitle = ""
                    return (try? await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                        localizedReason: "Confirm changes to your Postkey spending limits.")) == true
                }
                let summary = "Phone limits saved. $\(change.proposed.dailyUSD) over 24 hours, $\(change.proposed.feeUSD) per fee. USD estimates \(change.proposed.requirePrices ? "required" : "optional")."
                container.authLog.append(eventType: "SPENDING_LIMITS_CHANGED", summary: summary)
                onSave()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func difference(_ label: String, _ old: String, _ new: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            Text("\(old) → \(new)").font(.headline.monospacedDigit())
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label), from \(old) to \(new)")
    }
}
