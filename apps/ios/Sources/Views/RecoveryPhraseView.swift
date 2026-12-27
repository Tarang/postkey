import SwiftUI

/// Import is a separate, offline path. Only the selected account crosses
/// the preview boundary, and only after an explicit address confirmation.
struct AccountImport {
    let handle: OpaqueSpendingKeyHandle
    let account: UInt32
    var address: String { AddressFormatting.toChecksumAddress(handle.address) ?? handle.address }

    enum Issue: LocalizedError {
        case invalid, unavailable, savedWallet
        var errorDescription: String? {
            switch self {
            case .invalid: "Check the spelling and order of your 12 or 24 English words and the account number."
            case .unavailable: "Import requires the Postkey signing component."
            case .savedWallet: "Use Add wallet to import into a new profile."
            }
        }
    }

    static func preview(core: PostkeyCoreBridging, words: String, account: UInt32) throws -> Self {
        guard (1...0x8000_0000).contains(account), words.utf8.count < 512 else { throw Issue.invalid }
        let parts = words.split(whereSeparator: \.isWhitespace)
        guard [12, 24].contains(parts.count),
              parts.allSatisfy({ $0.allSatisfy { $0.isASCII && $0.isLetter } }) else { throw Issue.invalid }
        #if POSTKEY_CORE_FFI_LINKED
        guard let native = core as? UniFFIPostkeyCoreBridge else { throw Issue.unavailable }
        do {
            let key = try native.importSelectedAccount(words: parts.joined(separator: " "), index: account - 1)
            return Self(handle: key, account: account)
        } catch { throw Issue.invalid }
        #else
        throw Issue.unavailable
        #endif
    }

    @MainActor
    func save(into container: AppContainer) async throws {
        guard container.policyStore.pocketConfig == nil, container.policyStore.pairedWorker == nil else {
            throw Issue.savedWallet
        }
        if let duplicate = container.policyStore.otherWalletName?(address) {
            throw WalletCommitError.duplicate(duplicate)
        }
        let service = container.recoveryService
        let config = try await Task.detached(priority: .userInitiated) {
            try service.stageRestoredAccount(handle)
        }.value
        try container.commitStandardWallet(config, replacing: nil)
        container.biometricRecovery.markRecoveredWithFreshHardwareKey()
        container.authLog.append(eventType: "WALLET_ACCOUNT_IMPORTED",
                                 summary: "Imported one Ethereum-compatible account on this iPhone")
    }
}

struct RecoveryPhraseView: View {
    let container: AppContainer
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var words = ""
    @State private var account = "1"
    @State private var candidate: AccountImport?
    @State private var matched = false
    @State private var busy = false
    @State private var warning: String?
    @State private var generation = UUID()
    @FocusState private var focused: Bool
    private var count: Int { words.split(whereSeparator: \.isWhitespace).count }

    var body: some View {
        NavigationStack {
            AdaptivePageContainer {
                if let candidate {
                    PostkeyHeading("Is this your account?", subtitle: "Compare the full address with the one in Phantom or your other wallet. Polygon and Ethereum use the same address for this account.")
                    PostkeyCard {
                        Label("Account \(candidate.account)", systemImage: "wallet.bifold")
                            .font(.headline)
                        MiddleHighlightAddressView(address: candidate.address, emphasizeMiddle: true)
                            .privacySensitive()
                        Divider()
                        Toggle("I checked the full address", isOn: $matched)
                            .font(.subheadline.weight(.semibold)).tint(PostkeyTheme.emerald)
                    }
                    Text("This iPhone will be able to sign for this account. Your original wallet keeps access. You’ll connect apps separately. Polygon is view only.")
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    if let warning { PostkeyBanner(.warning, title: warning) }
                    PostkeyPrimaryButton("Add this account", icon: "plus", isLoading: busy) {
                        Task { await save(candidate) }
                    }.disabled(!matched || busy)
                    PostkeySecondaryButton("Try a different account") { clear() }.disabled(busy)
                } else {
                    PostkeyHeading("Import recovery phrase", subtitle: "For Phantom and other wallets using the standard Ethereum account path. Only the selected account is added.")
                    VStack(alignment: .leading, spacing: 10) {
                        Label("On this iPhone only", systemImage: "lock.fill").font(.headline)
                        Text("Use your own software wallet’s 12 or 24 English words. Never enter a Ledger recovery phrase. Keep your original backup.")
                            .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Recovery words").font(.headline)
                            Spacer()
                            Text("\(count) words").font(.subheadline.monospacedDigit())
                                .foregroundStyle(PostkeyTheme.textSecondary)
                        }
                        SecureField("Separate words with spaces", text: $words)
                            .privacySensitive().focused($focused).textInputAutocapitalization(.never)
                            .autocorrectionDisabled().keyboardType(.asciiCapable).submitLabel(.done)
                            .onChange(of: words) { _, value in
                                if value.utf8.count > 512 { words = ""; warning = "Enter only the recovery words." }
                            }
                            .padding(16).background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 15))
                        HStack {
                            Text("Account number").font(.headline)
                            Spacer()
                            TextField("1", text: $account)
                                .keyboardType(.numberPad).multilineTextAlignment(.center)
                                .frame(width: 80).padding(12)
                                .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 15))
                                .accessibilityLabel("Account number")
                        }
                        Text("Use 1 for the first account, 2 for the second, and so on.")
                            .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                    }
                    if let warning { PostkeyBanner(.warning, title: warning) }
                    PostkeyPrimaryButton("Review address", icon: "arrow.right", isLoading: busy) {
                        Task { await preview() }
                    }.disabled(busy || ![12, 24].contains(count) || UInt32(account) == nil)
                }
            }
            .navigationTitle("Import account").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { clear(); dismiss() }.disabled(busy)
                }
            }
            .interactiveDismissDisabled(busy)
            .onChange(of: phase) { _, phase in
                if phase == .background { clear() }
            }
            .onDisappear { clear() }
        }
        .tint(PostkeyTheme.accent)
    }

    private func clear() {
        generation = UUID()
        words = ""
        candidate = nil
        matched = false
        warning = nil
    }

    private func preview() async {
        guard !busy, let number = UInt32(account) else { return }
        focused = false
        let value = words
        clear()
        let id = generation
        let core = container.coreBridge
        busy = true
        defer { busy = false }
        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try AccountImport.preview(core: core, words: value, account: number)
            }.value
            guard id == generation, phase != .background else { return }
            if let duplicate = container.policyStore.otherWalletName?(result.address) {
                warning = WalletCommitError.duplicate(duplicate).localizedDescription
                return
            }
            candidate = result
        } catch { if id == generation { warning = error.localizedDescription } }
    }

    private func save(_ selected: AccountImport) async {
        guard matched, candidate?.address == selected.address, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            try await selected.save(into: container)
            clear()
            dismiss()
        } catch let error as WalletCommitError {
            warning = error.localizedDescription
        } catch {
            warning = "Couldn’t save this wallet. Check your iPhone’s biometric settings and try again."
        }
    }
}
