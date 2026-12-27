import SwiftUI

/// Keep checks opt-in. A public address still links a request to a wallet.
/// Results live only for this wallet and do not affect signing policies.
struct WalletAssetsView: View {
    let pocket: PocketConfiguration
    let preferences: RpcPreferences
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.ledgerProfile) private var profiles
    @State private var selection: UInt64?
    @State private var balances: [NetworkBalance] = []
    @State private var rates: PortfolioRates = .unavailable
    @State private var checkedAt: Date?
    @State private var lookup: UUID?
    @State private var saved: PolygonWatch?
    @State private var watchError: String?
    @State private var networkError: String?
    @State private var confirmRemoval = false
    private let watchStore = PolygonWatchStore()
    private var ledger: SupportedChain? { pocket.ledgerChainID.flatMap(SupportedChain.byChainId) }
    private var summary: PortfolioEstimate { rates.estimate(for: balances) }
    private var showComparisonFirst: Bool { lookup == nil && summary.isZero }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Wallet balances").font(.title2.weight(.bold)).tracking(-0.6)
                        .accessibilityAddTraits(.isHeader)
                    Text(verbatim: (profiles?.activeName ?? "Postkey") + " · " + PostkeyAddressPill(pocket.pocketAddress).compactAddress)
                        .lineLimit(1).truncationMode(.middle)
                        .font(.caption.monospaced()).foregroundStyle(PostkeyTheme.textSecondary)
                        .accessibilityLabel("Postkey wallet \(pocket.pocketAddress)").privacySensitive()
                }
                Spacer()
                if checkedAt != nil {
                    Button { check() } label: {
                        Image(systemName: "arrow.clockwise").frame(width: 44, height: 44)
                    }.accessibilityLabel("Refresh Postkey balances").disabled(lookup != nil)
                }
            }
            if let networkError {
                PostkeyBanner(.warning, title: networkError)
            } else if lookup != nil {
                ProgressView(ledger == nil ? "Checking four networks…" : "Checking this wallet…")
                    .frame(maxWidth: .infinity, minHeight: 126)
            } else if balances.isEmpty {
                checkBalances
            } else {
                results
            }
            Divider()
            if let watchError {
                PostkeyBanner(.warning, title: watchError)
                VStack(alignment: .leading, spacing: 0) {
                    Button("Try again", action: loadWatch).frame(minHeight: 44)
                    Button("Forget address", role: .destructive) { confirmRemoval = true }
                        .frame(minHeight: 44)
                }.font(.subheadline.weight(.semibold))
            }
            if let saved {
                watchedAddress(saved)
            }
            if !showComparisonFirst { comparisonLink }
        }
        .padding(.top, 5)
        .onAppear(perform: loadWatch)
        .confirmationDialog("Forget this address?", isPresented: $confirmRemoval, titleVisibility: .visible) {
            Button("Forget address", role: .destructive, action: removeWatch)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the saved address from this iPhone. Your wallets and their funds stay unchanged.")
        }
        .task(id: lookup) {
            guard let id = lookup else { return }
            guard pocket.ledgerChainID == nil || ledger != nil else {
                networkError = "This version doesn’t support the wallet network."
                lookup = nil
                return
            }
            let values: [NetworkBalance]
            let service = WalletBalanceService()
            let testnet = ledger?.isTestnet == true
            async let prices = PortfolioValuationService().rates(isTestnet: testnet)
            if let ledger {
                values = [await service.ledgerBalances(for: pocket.pocketAddress, chain: ledger, preferences: preferences)]
            } else {
                values = await service.balances(for: pocket.pocketAddress, preferences: preferences)
            }
            let snapshot = await prices
            guard !Task.isCancelled, id == lookup else { return }
            rates = snapshot
            balances = values
            if checkedAt == nil {
                selection = ledger?.id ?? values.first(where: { $0.hasFunds })?.id ??
                    values.first(where: { $0.isUnavailable || $0.isPartial })?.id ?? 137
            }
            checkedAt = .now
            lookup = nil
        }
        .onChange(of: preferences) { _, _ in
            lookup = nil
            checkedAt = nil
            balances.removeAll()
            rates = .unavailable
            networkError = nil
        }
        .onDisappear {
            // Prevent a navigation round trip from issuing another RPC request.
            lookup = nil
        }
    }

    private func check() {
        lookup = UUID()
    }

    private var comparisonLink: some View {
        NavigationLink {
            PolygonAddressView(current: pocket.pocketAddress, preferences: preferences, saved: $saved)
        } label: {
            HStack(spacing: 8) {
                NetworkSymbol(chain: 137, diameter: 28)
                Text(saved == nil || showComparisonFirst ? "Check a Polygon address" : "Check another address")
                    .font(.subheadline.weight(.semibold))
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.footnote.bold()).foregroundStyle(PostkeyTheme.textMuted)
            }.frame(minHeight: 44).contentShape(Rectangle())
        }.buttonStyle(PostkeyPressStyle())
    }

    private func loadWatch() {
        do {
            saved = try watchStore.load(for: pocket.pocketAddress)
            watchError = nil
        } catch {
            saved = nil
            watchError = "Couldn’t read the saved Polygon address."
        }
    }

    private func removeWatch() {
        do {
            try watchStore.remove(for: pocket.pocketAddress)
            saved = nil
            watchError = nil
        } catch {
            watchError = "Couldn’t remove the saved Polygon address."
        }
    }

    private func watchedAddress(_ watch: PolygonWatch) -> some View {
        PostkeyCard(padding: 17) {
            HStack(spacing: 10) {
                NetworkSymbol(chain: 137, diameter: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: watch.label.rawValue).font(.headline)
                    Text("View only").font(.caption.weight(.semibold)).foregroundStyle(PostkeyTheme.cyan)
                }.accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                if watchError == nil {
                    Button { confirmRemoval = true } label: {
                        Image(systemName: "bookmark.slash").frame(width: 44, height: 44)
                    }.buttonStyle(PostkeyPressStyle()).accessibilityLabel("Forget saved address")
                }
            }
            DisclosureGroup {
                MiddleHighlightAddressView(address: watch.address, emphasizeMiddle: false)
                    .padding(.top, 8).privacySensitive()
            } label: {
                PostkeyAddressPill(watch.address).frame(minHeight: 44).privacySensitive()
            }.accessibilityHint("Show the full saved address.")
            Text("View only on this iPhone. Grok Bot still checks the address you connected.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
            PolygonReadout(address: watch.address, preferences: preferences)
                .id(watch.address)
        }
    }

    private var checkBalances: some View {
        PostkeyCard(padding: 17) {
            HStack(spacing: -5) {
                ForEach(ledger.map { [$0.id] } ?? [137, 1, 8453, 42161] as [UInt64], id: \.self) { chain in
                    NetworkSymbol(chain: chain, diameter: 32)
                        .overlay(Circle().stroke(PostkeyTheme.surface, lineWidth: 2))
                }
            }.accessibilityHidden(true)
            Text(ledger.map { "Check USDC and ETH for network fees on " + $0.displayName + "." } ?? "See ETH, POL and selected stablecoins on Polygon, Ethereum, Base and Arbitrum, with an estimated value in USD.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                .lineSpacing(2).fixedSize(horizontal: false, vertical: true)
            Button(action: check) {
                HStack {
                    Text("Check balances").font(.headline)
                    Spacer()
                    Image(systemName: "arrow.down.circle.fill").font(.title2)
                }.foregroundStyle(PostkeyTheme.accent)
                    .frame(minHeight: 44).contentShape(Rectangle())
            }.buttonStyle(PostkeyPressStyle())
                .accessibilityHint(ledger == nil ? "Sends your public wallet address to the four network providers." : "Checks the configured Ledger network.")
        }
    }

    private var results: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let checkedAt {
                if ledger?.isTestnet == true {
                    PostkeyStatusBadge("Test network", color: PostkeyTheme.amber)
                    BalanceCheckTime(date: checkedAt)
                } else {
                    ValuationHeader(estimate: summary, date: checkedAt)
                }
            }
            if balances.allSatisfy(\.isUnavailable) {
                Text("No balances could be read. Open a network for details.")
                    .foregroundStyle(PostkeyTheme.amber).font(.subheadline.weight(.medium))
            } else if balances.contains(where: { $0.isPartial || $0.isUnavailable }) {
                let missing = balances.flatMap(\.assets).filter { $0.amount == nil }.count
                Text(missing == 1 ? "One balance is unavailable. Refresh to try again." :
                        "\(missing) balances are unavailable. Refresh to try again.")
                    .foregroundStyle(PostkeyTheme.amber).font(.subheadline.weight(.medium))
            } else if !balances.contains(where: { $0.hasFunds }) {
                Text("The listed assets are zero at this address. You can check a different account without switching wallets.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            }
            if showComparisonFirst { comparisonLink }
            ForEach(balances.sorted { $0.id == 137 && $1.id != 137 }) { network in
                DisclosureGroup(isExpanded: Binding(
                    get: { selection == network.id },
                    set: { expanded in selection = expanded ? network.id : nil }
                )) {
                    AssetAmounts(network: network, rates: rates)
                } label: {
                    HStack(spacing: 12) {
                        NetworkSymbol(chain: network.id, diameter: 34)
                        let layout = typeSize >= .xxLarge ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) :
                            AnyLayout(HStackLayout(spacing: 8))
                        layout {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(network.chain.displayName).font(.headline)
                                if network.id == 137 {
                                    Text("View only").font(.caption).foregroundStyle(PostkeyTheme.textSecondary)
                                }
                            }
                            if typeSize < .xxLarge { Spacer(minLength: 0) }
                            NetworkValue(network: network, estimate: rates.estimate(for: [network]))
                        }
                    }.frame(minHeight: 48)
                }
                .padding(.vertical, 9).padding(.horizontal, 14)
                .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            }
            Text(ledger == nil ? "Only the tokens listed here are checked. Polygon transfers aren’t supported." : "Phone payments are limited to USDC. Your Ledger controls how much you can spend.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
        }
    }
}

private struct ValuationHeader: View {
    let estimate: PortfolioEstimate
    let date: Date
    @State private var showSource = false

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .center, spacing: 4) {
                Text(estimate.isPartial && estimate.dollars != nil ? "Partial estimate · USD" : "Estimated value · USD")
                    .font(.subheadline.weight(.medium)).foregroundStyle(PostkeyTheme.textSecondary)
                Spacer(minLength: 0)
                Button { showSource = true } label: {
                    Image(systemName: "info.circle").frame(width: 44, height: 44)
                }
                .buttonStyle(PostkeyPressStyle())
                .accessibilityLabel("About USD estimates")
            }
            if let dollars = estimate.display {
                Text(verbatim: dollars)
                    .font(.system(.largeTitle, design: .rounded, weight: .bold)).monospacedDigit()
                    .foregroundStyle(PostkeyTheme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel(dollars == "< $0.01" ? "Less than one US cent" : dollars)
            } else {
                Text("Unavailable").font(.title2.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.amber)
            }
            BalanceCheckTime(date: date)
            if estimate.missingPrices > 0 {
                Text(estimate.missingPrices == 1 ? "One holding has no USD price." :
                        "\(estimate.missingPrices) holdings have no USD price.")
                    .font(.footnote.weight(.medium)).foregroundStyle(PostkeyTheme.amber)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .privacySensitive()
        .alert("About USD estimates", isPresented: $showSource) {
            Button("Done", role: .cancel) {}
        } message: {
            Text("This estimate covers the listed assets at this address when you last checked. Postkey requests public USD rates from Coinbase without sharing your address or balances. USDT0 and USDC.e use USDT and USDC reference rates. Actual trade prices can differ.")
        }
    }
}

private struct NetworkValue: View {
    let network: NetworkBalance
    let estimate: PortfolioEstimate

    var body: some View {
        VStack(alignment: .trailing, spacing: 2) {
            if network.chain.isTestnet {
                Text(network.isUnavailable ? "Unavailable" : network.isPartial ? "Partial" : "Checked")
            } else if let value = estimate.display {
                Text(verbatim: value).monospacedDigit()
                if estimate.isPartial {
                    Text("Partial").font(.caption).foregroundStyle(PostkeyTheme.amber)
                }
            } else {
                Text(network.isUnavailable ? "Unavailable" : "USD unavailable")
            }
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(estimate.isPartial || network.isUnavailable ? PostkeyTheme.amber :
                            network.hasFunds ? PostkeyTheme.textPrimary : PostkeyTheme.textSecondary)
        .accessibilityElement(children: .combine)
        .privacySensitive()
    }
}

private struct AssetAmounts: View {
    let network: NetworkBalance
    let rates: PortfolioRates

    private var issue: String? {
        switch network.verificationIssue {
        case .invalidAddress: return "The address is incomplete or invalid. Check the full address."
        case .invalidProvider: return "Check the network provider in Settings. It needs an HTTPS address."
        case .wrongNetwork: return "The provider didn’t confirm \(network.chain.displayName). Your address wasn’t sent."
        case .unreachable: return "Couldn’t reach a verified provider. Check your connection and try again."
        case nil:
            if network.isUnavailable { return "The provider couldn’t return balances. Try again later." }
            if network.isPartial { return "Some amounts are unavailable. Try again later." }
            return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Divider()
            if let issue {
                Text(issue).font(.subheadline).foregroundStyle(PostkeyTheme.amber)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(network.assets) { value in
                let symbol = network.id == 137 && value.asset.symbol == "USDT0" ? "USDT (USDT0)" : value.asset.symbol
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(symbol).font(.subheadline.weight(.medium)).fixedSize()
                        Spacer(minLength: 4)
                        amount(value, alignment: .trailing).fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        Text(symbol).font(.subheadline.weight(.medium))
                        amount(value, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                    }
                }.accessibilityElement(children: .combine)
            }
        }.padding(.vertical, 9).privacySensitive()
    }

    private func amount(_ value: AssetBalance, alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: 3) {
            Text(verbatim: value.amount ?? "Unavailable")
                .font(.body.monospacedDigit().weight(.medium))
                .foregroundStyle(value.amount == nil ? PostkeyTheme.amber : value.isPositive
                                 ? PostkeyTheme.textPrimary : PostkeyTheme.textSecondary)
                .environment(\.layoutDirection, .leftToRight)
            if value.isPositive && !network.chain.isTestnet {
                let usd = rates.dollars(for: value).map(PortfolioEstimate.formatUSD)
                Text(verbatim: usd ?? "USD unavailable")
                    .font(.caption.monospacedDigit().weight(.medium))
                    .foregroundStyle(usd == nil ? PostkeyTheme.amber : PostkeyTheme.textSecondary)
            }
        }
    }
}

private struct BalanceCheckTime: View {
    let date: Date

    var body: some View {
        Text("Last check \(date.formatted(date: .abbreviated, time: .shortened))")
            .font(.caption).foregroundStyle(PostkeyTheme.textSecondary)
            .accessibilityLabel("Last balance check \(date.formatted(date: .abbreviated, time: .shortened))")
    }
}

/// Reused for a one-off comparison and a bookmarked address. Only the button
/// issues requests. Balance snapshots and the last check time stay in memory.
private struct PolygonReadout: View {
    let address: String
    let preferences: RpcPreferences
    @State private var result: NetworkBalance?
    @State private var rates: PortfolioRates = .unavailable
    @State private var checkedAt: Date?
    @State private var request: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if request == nil, let result, let checkedAt {
                ValuationHeader(estimate: rates.estimate(for: [result]), date: checkedAt)
                AssetAmounts(network: result, rates: rates)
            }
            Text("Checking shares this public address with the Polygon provider to look up POL and USDT.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            PostkeyPrimaryButton(buttonTitle, icon: "arrow.clockwise", isLoading: request != nil) {
                request = UUID()
            }
            .accessibilityHint("Checks only this address. No money can move.")
        }
        .task(id: request) {
            guard let request else { return }
            async let prices = PortfolioValuationService().rates()
            let value = await WalletBalanceService().polygonBalances(for: address, preferences: preferences)
            let snapshot = await prices
            guard !Task.isCancelled, request == self.request else { return }
            result = value
            rates = snapshot
            checkedAt = .now
            self.request = nil
        }
        .onChange(of: preferences) { _, _ in
            request = nil
            checkedAt = nil
            result = nil
            rates = .unavailable
        }
        .onDisappear { request = nil }
    }

    private var buttonTitle: String {
        if request != nil { return "Checking Polygon…" }
        guard let result else { return "Check Polygon balance" }
        return result.isUnavailable || result.isPartial ? "Try again" : "Refresh balance"
    }
}

struct PolygonAddressView: View {
    let current: String?
    let preferences: RpcPreferences
    @Binding private var saved: PolygonWatch?
    @State private var pasted: String?
    @State private var invalid = false
    @State private var selectedLabel = PolygonWatch.Label.polygon
    @State private var confirmReplace = false
    @State private var saveFailed = false

    init(current: String?, preferences: RpcPreferences, saved: Binding<PolygonWatch?> = .constant(nil)) {
        self.current = current
        self.preferences = preferences
        self._saved = saved
    }

    var body: some View {
        AdaptiveColumns {
            NetworkSymbol(chain: 137, diameter: 58)
            PostkeyHeading("POL and USDT", subtitle: "In Phantom or another wallet, copy the public Polygon address for the account you want to check.")
            if let current {
                VStack(alignment: .leading, spacing: 8) {
                    Text("This Postkey wallet").font(.headline)
                    MiddleHighlightAddressView(address: current, emphasizeMiddle: false)
                        .privacySensitive()
                }
            }
            VStack(alignment: .leading, spacing: 10) {
                Text("Paste only the public address starting with 0x. Never enter recovery words or a private key.")
                    .foregroundStyle(PostkeyTheme.textSecondary).font(.subheadline)
                PasteButton(payloadType: String.self) { items in
                    pasted = items.count == 1 ? items.first.flatMap(PublicAddressCheck.validated) : nil
                    invalid = pasted == nil
                    selectedLabel = .polygon
                    saveFailed = false
                }
                .labelStyle(.titleAndIcon).buttonBorderShape(.capsule).controlSize(.large)
                .accessibilityLabel("Paste a public Polygon address")
                if invalid {
                    Text("Copy a complete 0x address, then paste it again.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.coral)
                }
            }
        } detail: {
            if let pasted {
                PostkeyCard {
                    Text("Pasted address").font(.headline)
                    MiddleHighlightAddressView(address: pasted, emphasizeMiddle: false)
                        .privacySensitive()
                    if let current {
                        if current.lowercased() == pasted.lowercased() {
                            PostkeyBanner(.success, title: "Addresses match",
                                          message: "Both wallets show the same public address on Polygon.")
                        } else {
                            PostkeyBanner(.info, title: "Different addresses",
                                          message: "Grok Bot still checks its connected address. To use another wallet, add it from the wallet menu and reconnect Grok Bot.")
                        }
                    }
                    PolygonReadout(address: pasted, preferences: preferences).id(pasted)
                }
                if let current, current.lowercased() != pasted.lowercased() {
                    bookmarkOptions(for: pasted)
                }
            }
            Text("Polygon USDT can also appear as USDT0. Polygon transfers aren’t available in Postkey.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .navigationTitle("Check an address").navigationBarTitleDisplayMode(.inline)
        .toolbar(.visible, for: .navigationBar)
    }

    @ViewBuilder private func bookmarkOptions(for address: String) -> some View {
        if saved?.address == address {
            PostkeyBanner(.success, title: "Saved to Wallet",
                          message: "Check this view-only address whenever you like. It won’t refresh automatically.")
        } else {
            PostkeyCard(padding: 17) {
                Text("Keep this address?").font(.headline)
                Text("Save one view-only address on this iPhone to check later. It won’t change your Postkey wallet.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                LabeledContent("Label") {
                    Picker("Saved address label", selection: $selectedLabel) {
                        ForEach(PolygonWatch.Label.allCases, id: \.self) { label in
                            Text(verbatim: label.rawValue).tag(label)
                        }
                    }
                    .pickerStyle(.menu).labelsHidden().frame(minHeight: 44)
                }
                if saveFailed {
                    Text("Couldn’t save the address. Try again.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.coral)
                }
                PostkeySecondaryButton(saved == nil ? "Save to this iPhone" : "Replace saved address",
                                       icon: "bookmark") {
                    if saved == nil { save(address) }
                    else { confirmReplace = true }
                }
                .confirmationDialog("Replace the saved address?", isPresented: $confirmReplace, titleVisibility: .visible) {
                    Button("Replace saved address", role: .destructive) { save(address) }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("You can paste the previous address again at any time. This only changes the view-only address in Wallet.")
                }
            }
        }
    }

    private func save(_ address: String) {
        guard let current else { return }
        do {
            saved = try PolygonWatchStore().save(PolygonWatch(address: address, label: selectedLabel), for: current)
            saveFailed = false
        } catch {
            saveFailed = true
        }
    }
}

private struct NetworkSymbol: View {
    let chain: UInt64
    let diameter: CGFloat

    var body: some View {
        ZStack {
            Circle().fill(color.gradient)
            Image(systemName: symbol).font(.system(size: diameter * 0.47, weight: .bold))
                .foregroundStyle(.white)
        }.frame(width: diameter, height: diameter).accessibilityHidden(true)
    }

    private var color: Color {
        switch chain {
        case 137: return Color(red: 0.47, green: 0.21, blue: 0.89)
        case 8453: return Color(red: 0.04, green: 0.29, blue: 1)
        case 42161: return Color(red: 0.08, green: 0.23, blue: 0.36)
        default: return Color(red: 0.35, green: 0.43, blue: 0.77)
        }
    }

    private var symbol: String {
        switch chain {
        case 137: return "link"
        case 8453: return "square.fill"
        case 42161: return "hexagon"
        default: return "diamond.fill"
        }
    }
}
