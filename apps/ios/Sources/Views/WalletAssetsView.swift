import SwiftUI

/// Keep checks opt-in. A public address still links a request to a wallet.
/// Results live only for this wallet and do not affect signing policies.
struct WalletAssetsView: View {
    let pocket: PocketConfiguration
    let preferences: RpcPreferences
    @State private var selection: UInt64?
    @State private var balances: [NetworkBalance] = []
    @State private var checkedAt: Date?
    @State private var checking = false
    @State private var lookup: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack {
                Text("Balances").font(.title2.weight(.bold)).tracking(-0.6)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if let checkedAt {
                    Text(checkedAt, style: .relative)
                        .font(.caption).foregroundStyle(PostkeyTheme.textSecondary)
                    Button { check() } label: {
                        Image(systemName: "arrow.clockwise").frame(width: 44, height: 44)
                    }.accessibilityLabel("Refresh balances").disabled(checking)
                }
            }
            if checking {
                ProgressView("Checking four networks…")
                    .frame(maxWidth: .infinity, minHeight: 126)
            } else if balances.isEmpty {
                checkBalances
            } else {
                results
            }
            Divider()
            NavigationLink {
                PolygonAddressView(current: pocket.pocketAddress, preferences: preferences)
            } label: {
                HStack(spacing: 8) {
                    NetworkSymbol(chain: 137, diameter: 28)
                    Text("Check a Polygon address").font(.subheadline.weight(.semibold))
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right")
                        .font(.footnote.bold()).foregroundStyle(PostkeyTheme.textMuted)
                }.frame(minHeight: 44).contentShape(Rectangle())
            }.buttonStyle(PostkeyPressStyle())
        }
        .padding(.top, 5)
        .task(id: lookup) {
            guard let id = lookup else { return }
            let values = await WalletBalanceService().balances(for: pocket.pocketAddress, preferences: preferences)
            guard !Task.isCancelled, id == lookup else { return }
            balances = values
            selection = values.first(where: { $0.hasFunds })?.id ?? 137
            checkedAt = .now
            checking = false
            lookup = nil
        }
        .onChange(of: preferences) { _, _ in
            lookup = nil
            checking = false
            checkedAt = nil
            balances.removeAll()
        }
        .onDisappear {
            // Prevent a navigation round trip from issuing another RPC request.
            checking = false
            lookup = nil
        }
    }

    private func check() {
        checking = true
        lookup = UUID()
    }

    private var checkBalances: some View {
        PostkeyCard(padding: 17) {
            HStack(spacing: -5) {
                ForEach([137, 1, 8453, 42161] as [UInt64], id: \.self) { chain in
                    NetworkSymbol(chain: chain, diameter: 32)
                        .overlay(Circle().stroke(PostkeyTheme.surface, lineWidth: 2))
                }
            }.accessibilityHidden(true)
            Text("Check this public address for ETH, POL and selected stablecoins on Polygon, Ethereum, Base and Arbitrum.")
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
                .accessibilityHint("Sends your public wallet address to the four network providers.")
        }
    }

    private var results: some View {
        VStack(alignment: .leading, spacing: 10) {
            if balances.contains(where: { $0.isPartial || $0.isUnavailable }) {
                Text("Some balances couldn’t be checked. Try refreshing.")
                    .foregroundStyle(PostkeyTheme.amber).font(.subheadline.weight(.medium))
            } else if !balances.contains(where: { $0.hasFunds }) {
                Text("No balance in the assets checked. Other accounts and tokens may have funds.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            }
            ForEach(balances.sorted { $0.id == 137 && $1.id != 137 }) { network in
                DisclosureGroup(isExpanded: Binding(
                    get: { selection == network.id },
                    set: { expanded in selection = expanded ? network.id : nil }
                )) {
                    AssetAmounts(network: network)
                } label: {
                    HStack(spacing: 12) {
                        NetworkSymbol(chain: network.id, diameter: 34)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(network.chain.displayName).font(.headline)
                            if network.id == 137 {
                                Text("View only").font(.caption).foregroundStyle(PostkeyTheme.textSecondary)
                            }
                        }
                        Spacer(minLength: 4)
                        Text(network.isUnavailable ? "Unavailable" : network.isPartial ? "Partial" :
                                network.hasFunds ? "Balance found" : "Checked")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(network.isPartial || network.isUnavailable
                                             ? PostkeyTheme.amber : network.hasFunds
                                             ? PostkeyTheme.emerald : PostkeyTheme.textSecondary)
                    }.frame(minHeight: 48)
                }
                .padding(.vertical, 9).padding(.horizontal, 14)
                .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            }
            Text("Only the tokens listed here are checked. Polygon transfers aren’t supported.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
        }
    }
}

private struct AssetAmounts: View {
    let network: NetworkBalance

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Divider()
            ForEach(network.assets) { value in
                let symbol = network.id == 137 && value.asset.symbol == "USDT0" ? "USDT (USDT0)" : value.asset.symbol
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(symbol).font(.subheadline.weight(.medium)).fixedSize()
                        Spacer(minLength: 4)
                        amount(value).fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        Text(symbol).font(.subheadline.weight(.medium))
                        amount(value).fixedSize(horizontal: false, vertical: true)
                    }
                }.accessibilityElement(children: .combine)
            }
        }.padding(.vertical, 9).privacySensitive()
    }

    private func amount(_ value: AssetBalance) -> some View {
        Text(verbatim: value.amount ?? "Unavailable")
            .font(.body.monospacedDigit().weight(.medium))
            .foregroundStyle(value.amount == nil ? PostkeyTheme.amber : value.isPositive
                             ? PostkeyTheme.textPrimary : PostkeyTheme.textSecondary)
            .environment(\.layoutDirection, .leftToRight)
    }
}

// A pasted address is never persisted or used as a transaction destination.
enum PublicAddressCheck {
    static func validated(_ value: String) -> String? {
        guard value.utf8.count <= 80,
              value.utf8.allSatisfy({ $0 < 128 }),
              AddressFormatting.hasValidChecksum(value) else { return nil }
        return AddressFormatting.toChecksumAddress(value)
    }
}

struct PolygonAddressView: View {
    let current: String?
    let preferences: RpcPreferences
    @State private var pasted: String?
    @State private var invalid = false
    @State private var result: NetworkBalance?
    @State private var checking = false
    @State private var request: UUID?

    var body: some View {
        AdaptiveColumns {
            NetworkSymbol(chain: 137, diameter: 58)
            PostkeyHeading("USDT on Polygon", subtitle: "In Phantom, select the account that holds USDT. Copy its public Polygon address starting with 0x.")
            if let current {
                VStack(alignment: .leading, spacing: 8) {
                    Text("This Postkey wallet").font(.headline)
                    MiddleHighlightAddressView(address: current, emphasizeMiddle: false)
                }
            }
            VStack(alignment: .leading, spacing: 10) {
                Text("Paste only a public address. Never enter recovery words or a private key.")
                    .foregroundStyle(PostkeyTheme.textSecondary).font(.subheadline)
                PasteButton(payloadType: String.self) { items in
                    pasted = items.count == 1 ? items.first.flatMap(PublicAddressCheck.validated) : nil
                    invalid = pasted == nil
                    result = nil
                    request = nil
                    checking = false
                }
                .labelStyle(.titleAndIcon).buttonBorderShape(.capsule).controlSize(.large)
                .accessibilityLabel("Paste a public Polygon address")
                if invalid {
                    Text("Copy the complete 0x address from Phantom, then paste it again.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.coral)
                }
            }
        } detail: {
            if let pasted {
                PostkeyCard {
                    Text("Pasted address").font(.headline)
                    MiddleHighlightAddressView(address: pasted, emphasizeMiddle: false)
                    if let current {
                        if current.lowercased() == pasted.lowercased() {
                            PostkeyBanner(.success, title: "Addresses match", message: "Both apps show the same public address.")
                        } else {
                            PostkeyBanner(.warning, title: "Different addresses", message: "This Postkey wallet is separate. A balance check won’t import the other wallet.")
                        }
                    }
                    if let result {
                        AssetAmounts(network: result)
                        if result.isUnavailable || result.isPartial {
                            Text("A lookup failed. Refresh to try again.").foregroundStyle(PostkeyTheme.amber)
                        }
                    }
                    Text("Checking shares this public address with the Polygon network provider. It can’t move money.")
                        .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                    PostkeyPrimaryButton(result == nil ? "Check Polygon balance" : "Refresh balance",
                                         icon: "arrow.clockwise", isLoading: checking) {
                        checking = true
                        request = UUID()
                    }
                }
            }
            Text("Polygon USDT can also appear as USDT0. You can view USDT and POL here. Polygon transfers aren’t available in Postkey.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .navigationTitle("Check an address").navigationBarTitleDisplayMode(.inline)
        .toolbar(.visible, for: .navigationBar)
        .task(id: request) {
            guard let request, let pasted else { return }
            let value = await WalletBalanceService().polygonBalances(for: pasted, preferences: preferences)
            guard !Task.isCancelled, request == self.request, pasted == self.pasted else { return }
            result = value
            checking = false
            self.request = nil
        }
        .onDisappear { request = nil; checking = false }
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
