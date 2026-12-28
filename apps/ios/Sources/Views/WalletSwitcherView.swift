import SwiftUI

/// Always pair color with the name and actual public address. Colors are
/// decorative, never an identity check.
struct WalletEmblem: View {
    let wallet: WalletProfileRow
    var body: some View {
        let seed = (wallet.address ?? wallet.id).utf8.reduce(0) { ($0 * 31 + Int($1)) % 101 }
        let palette: [Color] = [.indigo, .teal, .purple, .blue, .pink, .brown]
        let color = wallet.id == "primary" ? PostkeyTheme.flame : palette[seed % palette.count]
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(color.gradient)
            .frame(width: 46, height: 36)
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: wallet.isLedger ? "key.fill" : "wallet.bifold.fill")
                    .font(.body.weight(.medium)).foregroundStyle(.white).padding(7)
            }
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.white.opacity(0.18)))
            .accessibilityHidden(true)
    }
}

struct WalletListLabel: View {
    let wallet: WalletProfileRow
    var body: some View {
        HStack(spacing: 12) {
            WalletEmblem(wallet: wallet)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: wallet.name).font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary).lineLimit(2)
                if let address = wallet.address, wallet.isReady {
                    Text(verbatim: PostkeyAddressPill(address).compactAddress)
                        .font(.caption.monospaced()).privacySensitive()
                        .accessibilityLabel(Text(verbatim: address).speechSpellsOutCharacters())
                } else {
                    Text("Finish setup").font(.caption)
                }
            }
            .multilineTextAlignment(.leading)
            .foregroundStyle(PostkeyTheme.textSecondary)
            Spacer(minLength: 2)
            if wallet.isActive {
                Image(systemName: "checkmark.circle.fill")
                    .font(.title3).foregroundStyle(PostkeyTheme.accent).accessibilityLabel("Active wallet")
            }
        }.accessibilityElement(children: .combine)
            .contentShape(Rectangle()).frame(minHeight: 50)
    }
}

struct WalletSwitcherView: View {
    @Environment(\.ledgerProfile) private var profile
    @Environment(\.dismiss) private var dismiss
    @State private var editing: WalletProfileRow?
    @State private var archiving: WalletProfileRow?
    @State private var showName = false
    @State private var name = ""
    @State private var archivedExpanded = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            AdaptivePageContainer {
                if let profile {
                    if showName {
                        naming(profile)
                    } else {
                        choices(profile)
                    }
                    if let error { PostkeyBanner(.warning, title: error) }
                }
            }
            .navigationTitle(showName ? (editing == nil ? "Add wallet" : "Rename wallet") : "Wallets")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(showName ? "Cancel" : "Done") {
                        if showName { reset() } else { dismiss() }
                    }
                }
            }
            .confirmationDialog("Archive this wallet?", isPresented: Binding(
                get: { archiving != nil }, set: { if !$0 { archiving = nil } }
            ), titleVisibility: .visible, presenting: archiving) { wallet in
                Button("Archive wallet") { changeArchive(wallet, to: true) }
                Button("Cancel", role: .cancel) {}
            } message: { wallet in
                Text("“\(wallet.name)” will be hidden from the main list. The keys and history stay on this iPhone. App access stays active until you revoke it in Apps.")
            }
        }
        .tint(PostkeyTheme.accent)
    }

    init(adding: Bool = false) {
        _showName = State(initialValue: adding)
    }

    private func choices(_ profile: LedgerProfile) -> some View {
        let wallets = profile.wallets.filter { !$0.isArchived }
        let archived = profile.wallets.filter(\.isArchived)
        return Group {
            PostkeyCard(padding: 14) {
                ForEach(wallets, id: \.id) { wallet in
                    HStack(spacing: 0) {
                        Button {
                            if wallet.isActive || profile.openWallet(id: wallet.id) { dismiss() }
                            else { takeError(profile) }
                        } label: {
                            WalletListLabel(wallet: wallet)
                        }.buttonStyle(PostkeyPressStyle())
                        Menu {
                            Button("Rename", systemImage: "pencil") {
                                editing = wallet
                                name = wallet.name
                                showName = true
                            }
                            if !wallet.isActive && !wallet.isLedger && wallet.isReady {
                                Button("Archive", systemImage: "archivebox") { archiving = wallet }
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle").font(.title3)
                                .foregroundStyle(PostkeyTheme.textSecondary)
                                .frame(width: 44, height: 44)
                        }.accessibilityLabel("Manage \(wallet.name)")
                    }
                    if wallet.id != wallets.last?.id { Divider() }
                }
            }
            Text("Each wallet keeps its own balances, apps and history. To use a different wallet in Grok Bot, reconnect it from Apps after switching.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            PostkeyPrimaryButton("Add wallet", icon: "plus") {
                reset()
                showName = true
            }
            if !profile.hasLedger && LedgerDeployment.current != nil {
                PostkeySecondaryButton("Set up a Ledger wallet", icon: "key") {
                    if profile.switchToLedger() { dismiss() } else { takeError(profile) }
                }
            }
            if !archived.isEmpty {
                DisclosureGroup("Archived wallets (\(archived.count))", isExpanded: $archivedExpanded) {
                    ForEach(archived, id: \.id) { wallet in
                        Button {
                            changeArchive(wallet, to: false)
                        } label: {
                            HStack {
                                WalletListLabel(wallet: wallet)
                                Text("Unarchive").font(.subheadline.weight(.semibold))
                            }.padding(.top, 10)
                        }.buttonStyle(.plain)
                    }
                }
                .font(.headline)
            }
        }
        .disabled(profile.container.isProcessingApproval)
    }

    private func naming(_ profile: LedgerProfile) -> some View {
        let names = profile.wallets.map { $0.name.lowercased() }
        let proposed = ((names.count + 1)...(names.count * 2 + 1)).map { "Wallet \($0)" }.first { !names.contains($0.lowercased()) } ?? "Wallet"
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return Group {
            PostkeyHeading("Wallet name", subtitle: editing == nil
                ? "Next, create a wallet, restore a Postkey backup or import an existing account. Your current wallet stays here."
                : "This name is only shown on your iPhone.")
            TextField(proposed, text: $name)
                .accessibilityLabel("Wallet name")
                .font(.headline).autocorrectionDisabled().padding()
                .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 16))
            PostkeyPrimaryButton(editing == nil ? "Continue" : "Save name") {
                if let editing {
                    if profile.renameWallet(id: editing.id, name: trimmed) { reset() }
                    else { takeError(profile) }
                } else if profile.addStandard(name: trimmed.isEmpty ? proposed : trimmed) {
                    dismiss()
                } else { takeError(profile) }
            }.disabled((editing != nil && trimmed.isEmpty) || profile.container.isProcessingApproval)
        }
    }

    private func reset() {
        name = ""
        editing = nil
        showName = false
        error = nil
    }

    private func takeError(_ profile: LedgerProfile) {
        error = profile.switchError ?? "Couldn’t update your wallets. Please try again."
        profile.switchError = nil
    }

    private func changeArchive(_ wallet: WalletProfileRow, to archived: Bool) {
        guard let profile else { return }
        if !profile.setArchived(id: wallet.id, archived: archived) { takeError(profile) }
    }
}
