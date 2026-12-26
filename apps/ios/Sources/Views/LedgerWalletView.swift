import SwiftUI

/// A separate profile keeps onboarding resumable while the owner signs in the browser.
struct LedgerWalletView: View {
    let container: AppContainer
    @Environment(\.ledgerProfile) private var profile
    @Environment(\.scenePhase) private var phase
    @State private var recovery: String?
    @State private var reviewed = false
    @State private var copied = false
    @State private var error: String?
    @State private var allowance: LedgerAllowance?
    @State private var check: UUID?
    private var pocket: PocketConfiguration? { container.policyStore.pocketConfig }
    private var active: Bool { pocket?.isBackupVerified == true }

    var body: some View {
        AdaptiveColumns {
            Image(systemName: "key.horizontal.fill")
                .font(.largeTitle).foregroundStyle(PostkeyTheme.accent)
                .frame(width: 72, height: 72)
                .background(PostkeyTheme.accent.opacity(0.1), in: Circle())
                .accessibilityHidden(true)
            PostkeyHeading(active ? "Ledger controls" : "One wallet, two roles",
                           subtitle: "Your iPhone signs each payment. Your Ledger sets the limits and can recover the funds.")
            if let deployment = LedgerDeployment.current {
                Label(deployment.chain.displayName + " · USDC only", systemImage: "network")
                    .font(.subheadline.weight(.semibold))
                if deployment.chain.isTestnet {
                    PostkeyBanner(.warning, title: "Test network", message: "Only use test tokens on this network.")
                }
            }
            if let wallet = pocket, let owner = wallet.ledgerBackupOwnerAddress {
                PostkeyCard {
                    Text("Ledger recovery address").font(.headline)
                    MiddleHighlightAddressView(address: owner, emphasizeMiddle: false)
                    Text("Smart wallet").font(.headline)
                    MiddleHighlightAddressView(address: wallet.pocketAddress, emphasizeMiddle: false)
                }
            }
        } detail: {
            if let error { PostkeyBanner(.error, title: error) }
            if let deployment = LedgerDeployment.current {
                if let pocket {
                    status(pocket, deployment)
                } else {
                    newWallet(deployment)
                }
            } else {
                PostkeyCard {
                    Text("Ledger setup isn’t enabled here").font(.headline)
                    Text("This build needs a verified network and wallet contract. Your original wallet stays available.")
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            if !active {
                PostkeySecondaryButton("Back to original profile", icon: "arrow.backward") { profile?.switchToPrimary() }
            }
        }
        .navigationTitle("Ledger wallet")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: check) {
            guard let id = check, let pocket else { return }
            defer { if check == id { check = nil } }
            do {
                let result = try await LedgerPolicyReader().read(pocket)
                guard !Task.isCancelled, check == id else { return }
                allowance = result
            } catch {
                if !Task.isCancelled, check == id { self.error = error.localizedDescription }
            }
        }
        .onChange(of: phase) { _, value in
            if value != .active { allowance = nil; check = nil; copied = false }
        }
    }

    private func newWallet(_ deployment: LedgerDeployment) -> some View {
        PostkeyCard {
            Text("Choose the recovery account").font(.title3.bold())
            Text("Copy the public Ethereum address shown on your Ledger. Anyone who controls that account can move all the money in this wallet.")
                .font(.subheadline).fixedSize(horizontal: false, vertical: true)
            PasteButton(payloadType: String.self) { items in
                reviewed = false
                recovery = items.count == 1 ? items.first.flatMap(PublicAddressCheck.validated) : nil
                error = recovery == nil ? LedgerIssue.invalidOwner.localizedDescription : nil
            }.buttonBorderShape(.capsule).controlSize(.large)
            if let recovery {
                MiddleHighlightAddressView(address: recovery, emphasizeMiddle: false)
                Toggle("I checked this address on my Ledger", isOn: $reviewed)
                    .font(.subheadline.weight(.medium))
            }
            Text("You’ll need Ledger controls in a browser and two Ledger confirmations. Network fees apply. No deposit is needed to prepare the wallet.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
            PostkeyPrimaryButton("Prepare wallet", icon: "key.fill") {
                guard let recovery, reviewed, pocket == nil, profile?.isSecondary == true else { return }
                do {
                    let key = try container.spendingStore.createSmartPocketP256Key()
                    let setup = try deployment.makePocket(publicKey: key, recovery: recovery)
                    try container.policyStore.saveNewLedgerWallet(setup)
                    self.error = nil
                } catch { self.error = error.localizedDescription }
            }.disabled(!reviewed || recovery == nil)
        }
    }

    @ViewBuilder
    private func status(_ pocket: PocketConfiguration, _ deployment: LedgerDeployment) -> some View {
        if let json = try? deployment.setup(for: pocket).json() {
            if !active {
                PostkeyCard {
                    Text("Approve on your Ledger").font(.title3.bold())
                    Text("Paste these public setup details into Postkey Ledger controls. Compare the wallet address, create it, then set your limits. Return here to check both confirmations.")
                        .font(.subheadline).fixedSize(horizontal: false, vertical: true)
                    PostkeySecondaryButton(copied ? "Copied" : "Copy setup details", icon: copied ? "checkmark" : "doc.on.doc") {
                        UIPasteboard.general.string = json
                        copied = true
                    }
                    ShareLink(item: json) {
                        Label("Share setup details", systemImage: "square.and.arrow.up").frame(minHeight: 44)
                    }.font(.subheadline.weight(.medium))
                    Text("Wait for verification before sending money. You can return to finish this later.")
                        .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            if let allowance { policyCard(allowance) }
            PostkeyPrimaryButton(active ? "Refresh limits" : "Check activation", icon: "arrow.clockwise", isLoading: check != nil) {
                self.error = nil
                allowance = nil
                check = UUID()
            }.disabled(check != nil)
            Text("The check sends your public wallet details to the network provider. Use Ledger controls to change limits, pause access or recover funds.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
        } else {
            PostkeyBanner(.error, title: "Check your wallet configuration", message: LedgerIssue.configuration.localizedDescription)
        }
    }

    private func policyCard(_ grant: LedgerAllowance) -> some View {
        PostkeyCard {
            Text(grant.frozen ? "Frozen by Ledger" : grant.canActivate() ? "Limits verified" : "Payments paused")
                .font(.title3.bold())
            if grant.expiry > 0 {
                LabeledContent("Per payment", value: units(grant.perPayment))
                LabeledContent("Rolling 24 hours", value: units(grant.rollingLimit))
                LabeledContent("Remaining", value: units(grant.remaining))
                LabeledContent("Expires") { Text(grant.expiresAt, format: .dateTime.month().day().hour().minute()) }
                LabeledContent("Fee budget", value: WireEncoding.formatAtomicDecimal(String(grant.gas), decimals: 18) + " ETH")
            }
            if !grant.canActivate() {
                Text("Review the freeze, spending permission and expiry on your Ledger.").font(.subheadline)
            } else if !active {
                PostkeyPrimaryButton("Open my wallet", icon: "checkmark") {
                    guard let pocket, grant.canActivate() else { return }
                    do {
                        try container.policyStore.confirmLedgerWallet(pocket.pocketAddress)
                        container.biometricRecovery.recordCurrentBiometryDomainState()
                        container.authLog.append(eventType: "SMART_POCKET_CREATED", summary: "Verified Ledger wallet " + pocket.pocketAddress)
                    } catch { self.error = error.localizedDescription }
                }
            }
        }
    }

    private func units(_ value: UInt64) -> String {
        WireEncoding.formatAtomicDecimal(String(value), decimals: 6) + " USDC"
    }
}
