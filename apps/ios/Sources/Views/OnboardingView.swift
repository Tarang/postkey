import SwiftUI
import UniformTypeIdentifiers

/// Consumer-grade, jargon-free 3-step wallet setup supporting BOTH Standard Wallet and Smart Wallet.
///
/// Security invariants preserved 100%:
/// - Standard Wallet Receive/Deposit QR stays strictly LOCKED until offline backup decryption check passes!
/// - Plaintext backup file contents are NEVER dumped directly on screen (native `.fileExporter` saves
///   `Postkey-Backup.postkey`; advanced manual copy uses local-only 2-minute expiring pasteboard).
/// - Every step has an explicit Back action (zero dead-end traps).
public struct OnboardingView: View {
    @Bindable public var viewModel: OnboardingViewModel

    @State private var showRestoreSheet: Bool = false
    @State private var showBackupFileExporter: Bool = false
    @State private var showVerifyFileImporter: Bool = false
    @State private var showAdvancedBackupCopy: Bool = false
    @State private var showStartOverConfirm: Bool = false
    @State private var copiedBackupFeedback: Bool = false
    @State private var reexportPassphrase: String = ""
    @State private var importedVerifyKitJson: String?
    @State private var importedVerifyFileName: String?

    public var body: some View {
        NavigationStack {
            Group {
                switch viewModel.step {
                case .welcome:
                    welcomeStep
                case .setupStandardPassword:
                    standardPasswordStep
                case .setupSmartWallet:
                    smartWalletStep
                case .saveAndVerifyBackup:
                    saveAndVerifyBackupStep
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .sheet(isPresented: $showRestoreSheet) {
                OfflineRestoreModalSheet(viewModel: viewModel)
            }
            .confirmationDialog(
                "Start setup over?",
                isPresented: $showStartOverConfirm,
                titleVisibility: .visible
            ) {
                Button("Start Over", role: .destructive) {
                    importedVerifyKitJson = nil
                    importedVerifyFileName = nil
                    viewModel.resetUnverifiedWalletAndGoBack()
                }
                Button("Keep Going", role: .cancel) {}
            } message: {
                Text("This wallet hasn't been funded yet. Starting over lets you pick a different wallet type or backup password.")
            }
        }
        .preferredColorScheme(.dark)
    }

    // MARK: - Step 1: Welcome & Wallet Type Choice

    private var welcomeStep: some View {
        AdaptivePageContainer(spacing: 22) {
            VStack(alignment: .leading, spacing: 14) {
                stepBadge(current: 1, total: 3)

                ZStack {
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [PostkeyTheme.cyan.opacity(0.28), PostkeyTheme.accent.opacity(0.06)],
                                center: .center,
                                startRadius: 4,
                                endRadius: 36
                            )
                        )
                        .frame(width: 64, height: 64)
                    Image(systemName: "key.shield.fill")
                        .font(.system(size: 30, weight: .semibold))
                        .foregroundStyle(PostkeyTheme.cyan)
                }

                Text("Welcome to Postkey")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                    .foregroundStyle(PostkeyTheme.textPrimary)

                Text("Let AI agents check balances and draft transactions, while only your phone can approve and send funds.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 8)

            VStack(spacing: 12) {
                walletOptionCard(
                    mode: .standardEOA,
                    title: "Standard Wallet",
                    badge: "Recommended",
                    icon: "wallet.bifold.fill",
                    summary: "Simple setup · Works with Phantom & MetaMask.",
                    detail: "Protected by Face ID with an encrypted backup file you save once."
                )

                walletOptionCard(
                    mode: .smartAccountP256,
                    title: "Smart Wallet",
                    badge: "Hardware Backup",
                    icon: "cpu.fill",
                    summary: "Hardware security chip lock + offline Ledger backup.",
                    detail: "Best if you already have a Ledger hardware wallet."
                )
            }

            if let err = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn't continue", message: err)
            }
        } footer: {
            StickyActionBar {
                PostkeyPrimaryButton("Continue", icon: "arrow.right") {
                    viewModel.proceedFromWelcome()
                }
                Button {
                    viewModel.errorMessage = nil
                    showRestoreSheet = true
                } label: {
                    Text("Restore an existing wallet")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(PostkeyTheme.cyan)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func walletOptionCard(
        mode: PocketMode,
        title: String,
        badge: String,
        icon: String,
        summary: String,
        detail: String
    ) -> some View {
        let selected = viewModel.selectedMode == mode
        return Button {
            withAnimation(.easeInOut(duration: 0.16)) {
                viewModel.selectedMode = mode
            }
        } label: {
            HStack(alignment: .top, spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(selected ? PostkeyTheme.accent.opacity(0.22) : PostkeyTheme.surfaceElevated)
                        .frame(width: 44, height: 44)
                    Image(systemName: icon)
                        .font(.title3)
                        .foregroundStyle(selected ? PostkeyTheme.cyan : PostkeyTheme.textSecondary)
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.headline)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                            .font(.title3)
                            .foregroundStyle(selected ? PostkeyTheme.accent : PostkeyTheme.textMuted)
                    }
                    PostkeyStatusBadge(badge, color: selected ? PostkeyTheme.cyan : PostkeyTheme.textSecondary)
                        .fixedSize(horizontal: true, vertical: false)
                    Text(summary)
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textPrimary.opacity(0.9))
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                selected ? PostkeyTheme.accent.opacity(0.10) : PostkeyTheme.surface,
                in: RoundedRectangle(cornerRadius: 16, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(selected ? PostkeyTheme.accent : PostkeyTheme.border, lineWidth: selected ? 1.8 : 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Step 2A: Standard Wallet Backup Password

    private var standardPasswordStep: some View {
        AdaptivePageContainer(spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                stepBadge(current: 2, total: 3)
                Text("Create a Backup Password")
                    .font(.title.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("This password locks your encrypted wallet backup file. Keep it in a password manager — Postkey never sees or stores it.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            PostkeyCard {
                PostkeyInputBox("Backup Password (12+ characters)") {
                    SecureField("Enter a strong password", text: $viewModel.recoveryPassphrase)
                        .textContentType(.newPassword)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                VStack(alignment: .leading, spacing: 6) {
                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule().fill(PostkeyTheme.surfaceElevated)
                            Capsule()
                                .fill(strengthColor)
                                .frame(width: max(8, geo.size.width * viewModel.passwordStrengthProgress))
                        }
                    }
                    .frame(height: 6)

                    Text(viewModel.passwordStrengthLabel)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(strengthColor)
                }

                PostkeyInputBox("Confirm Password") {
                    SecureField("Re-enter password", text: $viewModel.confirmPassphrase)
                        .textContentType(.newPassword)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }

            PostkeyBanner(
                .info,
                title: "Separate spending wallet",
                message: "Only fund this wallet with what you want your AI agents to spend. Keep your main savings elsewhere."
            )

            if let err = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Check your password", message: err)
            }
        } footer: {
            StickyActionBar {
                PostkeyPrimaryButton(
                    "Create Wallet & Backup",
                    icon: "lock.shield.fill",
                    isLoading: viewModel.isBusy
                ) {
                    Task { await viewModel.createStandardPocket() }
                }
                .disabled(viewModel.isBusy)
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    viewModel.goBack()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                        Text("Back")
                    }
                    .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
        }
    }

    private var strengthColor: Color {
        if viewModel.recoveryPassphrase.count < 12 { return PostkeyTheme.amber }
        if viewModel.recoveryPassphrase.count >= 16 { return PostkeyTheme.emerald }
        return PostkeyTheme.cyan
    }

    // MARK: - Step 2B: Smart Wallet Setup

    private var smartWalletStep: some View {
        AdaptivePageContainer(spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                stepBadge(current: 2, total: 2)
                Text("Set Up Smart Wallet")
                    .font(.title.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Your iPhone's security chip signs everyday approvals. Your offline Ledger wallet serves as your recovery backup.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            PostkeyCard {
                PostkeyInputBox("Ledger Backup Address") {
                    TextField("0x… (checksummed Ethereum address)", text: $viewModel.ledgerBackupOwnerAddress)
                        .font(.system(.callout, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                PostkeyInputBox("Account Factory Contract Address") {
                    TextField("0x… (deployed PostkeyAccountFactory)", text: $viewModel.smartAccountFactoryAddress)
                        .font(.system(.callout, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }

            if let err = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn't create Smart Wallet", message: err)
            }
        } footer: {
            StickyActionBar {
                PostkeyPrimaryButton(
                    "Create Smart Wallet",
                    icon: "cpu.fill",
                    isLoading: viewModel.isBusy
                ) {
                    viewModel.createSmartPocket()
                }
                .disabled(viewModel.isBusy)
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    viewModel.goBack()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                        Text("Back")
                    }
                    .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
        }
    }

    // MARK: - Step 3: Save Backup File & Confirm Unlock

    private var saveAndVerifyBackupStep: some View {
        AdaptivePageContainer(spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                stepBadge(current: 3, total: 3)
                Text("Save & Test Your Backup")
                    .font(.title.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Save your encrypted backup file to Apple Files, iCloud Drive, or 1Password, then confirm your password once to unlock your wallet.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            if let addr = viewModel.pendingWalletAddress {
                HStack(spacing: 8) {
                    Text("New wallet:")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    PostkeyAddressPill(addr)
                    Spacer()
                }
            }

            // Card 1: Save Backup File (NEVER dumps raw JSON!)
            PostkeyCard(
                borderColor: viewModel.hasSavedBackupFile ? PostkeyTheme.emerald.opacity(0.6) : PostkeyTheme.border
            ) {
                HStack {
                    Text("1. Save your backup file")
                        .font(.headline)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Spacer()
                    if viewModel.hasSavedBackupFile {
                        PostkeyStatusBadge("Saved", color: PostkeyTheme.emerald)
                    }
                }

                if viewModel.generatedRecoveryKitJson != nil {
                    Text("Stores an encrypted file (`Postkey-Backup.postkey`) locked with the password you just created.")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)

                    PostkeySecondaryButton(
                        viewModel.hasSavedBackupFile ? "Save Backup File Again" : "Save Backup File",
                        icon: "square.and.arrow.down.fill",
                        foreground: PostkeyTheme.cyan
                    ) {
                        showBackupFileExporter = true
                    }

                    DisclosureGroup(isExpanded: $showAdvancedBackupCopy) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Prefer pasting directly into a password manager note? Copies locally to this iPhone only and clears automatically in 2 minutes.")
                                .font(.caption2)
                                .foregroundStyle(PostkeyTheme.textSecondary)
                            Button {
                                if let kit = viewModel.generatedRecoveryKitJson {
                                    SensitivePasteboard.copy(kit, ttlSeconds: 120)
                                    copiedBackupFeedback = true
                                    viewModel.hasSavedBackupFile = true
                                }
                            } label: {
                                Label(
                                    copiedBackupFeedback ? "Copied (clears in 2 min)" : "Copy Backup Text (Local Only)",
                                    systemImage: copiedBackupFeedback ? "checkmark" : "doc.on.doc"
                                )
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(PostkeyTheme.cyan)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 6)
                    } label: {
                        Text("Advanced backup options")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                } else {
                    Text("App was reopened before verification finished. Re-enter a backup password to generate your backup file with Face ID, or choose the file you already saved.")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)

                    PostkeyInputBox("Backup Password (12+ chars)") {
                        SecureField("Enter password", text: $reexportPassphrase)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }

                    PostkeySecondaryButton("Re-create Backup File (Face ID)", icon: "faceid", foreground: PostkeyTheme.cyan) {
                        let pw = reexportPassphrase
                        reexportPassphrase = ""
                        Task { await viewModel.regenerateUnverifiedBackupWithFaceID(passphrase: pw) }
                    }
                    .disabled(viewModel.isBusy)
                }
            }
            .fileExporter(
                isPresented: $showBackupFileExporter,
                document: PostkeyBackupDocument(content: viewModel.generatedRecoveryKitJson ?? ""),
                contentType: .data,
                defaultFilename: "Postkey-Backup.postkey"
            ) { result in
                switch result {
                case .success:
                    viewModel.hasSavedBackupFile = true
                    viewModel.errorMessage = nil
                    viewModel.statusMessage = "Backup saved as Postkey-Backup.postkey."
                case .failure(let error):
                    viewModel.errorMessage = "Could not save backup file: \(error.localizedDescription)"
                }
            }

            // Card 2: Quick Backup Check
            PostkeyCard {
                Text("2. Confirm you can unlock it")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Re-enter your backup password so Postkey can verify your backup works before you deposit any funds.")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                PostkeyInputBox("Backup Password") {
                    SecureField("Re-enter your backup password", text: $viewModel.verificationReentryPassphrase)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                Button {
                    showVerifyFileImporter = true
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: importedVerifyFileName != nil ? "checkmark.circle.fill" : "folder")
                        Text(importedVerifyFileName.map { "Verifying file: \($0)" } ?? "Optional: Verify directly from saved file")
                    }
                    .font(.caption.weight(.medium))
                    .foregroundStyle(importedVerifyFileName != nil ? PostkeyTheme.emerald : PostkeyTheme.textSecondary)
                }
                .buttonStyle(.plain)
            }
            .fileImporter(
                isPresented: $showVerifyFileImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        do {
                            let text = try SafeBackupFileReader.readUtf8File(url: url)
                            importedVerifyKitJson = text
                            importedVerifyFileName = url.lastPathComponent
                            viewModel.hasSavedBackupFile = true
                            viewModel.errorMessage = nil
                        } catch {
                            viewModel.errorMessage = error.localizedDescription
                        }
                    }
                case .failure(let error):
                    viewModel.errorMessage = "Could not open backup file: \(error.localizedDescription)"
                }
            }

            if let status = viewModel.statusMessage {
                PostkeyBanner(.success, title: status)
            }
            if let err = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Verification failed", message: err)
            }
        } footer: {
            let canConfirm = (viewModel.hasSavedBackupFile || importedVerifyKitJson != nil) && !viewModel.isBusy
            StickyActionBar {
                if !viewModel.hasSavedBackupFile && importedVerifyKitJson == nil {
                    Text("Save your backup file in Step 1 first to enable confirmation.")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.amber)
                }
                PostkeyPrimaryButton(
                    "Confirm & Open Wallet",
                    icon: "checkmark.shield.fill",
                    tint: canConfirm ? PostkeyTheme.emerald : PostkeyTheme.surfaceElevated,
                    isLoading: viewModel.isBusy
                ) {
                    Task { await viewModel.verifyBackupBeforeFunding(overrideKitJson: importedVerifyKitJson) }
                }
                .disabled(!canConfirm)
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    showStartOverConfirm = true
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                        Text("Back")
                    }
                    .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
        }
    }

    private func stepBadge(current: Int, total: Int) -> some View {
        Text("STEP \(current) OF \(total)")
            .font(.caption2.weight(.bold))
            .tracking(1.0)
            .foregroundStyle(PostkeyTheme.cyan)
    }
}

// MARK: - Offline Restore Modal Sheet (Always Has Top-Left Cancel!)

private struct OfflineRestoreModalSheet: View {
    @Bindable var viewModel: OnboardingViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var showFileImporter: Bool = false
    @State private var showPasteFallback: Bool = false

    var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Restore Your Wallet")
                        .font(.title2.bold())
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text("Works completely offline — choose your saved Postkey backup file and enter your backup password.")
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }

                PostkeyCard {
                    PostkeySecondaryButton(
                        viewModel.restoreFileName.map { "Selected: \($0)" } ?? "Choose Backup File",
                        icon: viewModel.restoreFileName != nil ? "checkmark.doc.fill" : "folder.fill",
                        foreground: viewModel.restoreFileName != nil ? PostkeyTheme.emerald : PostkeyTheme.cyan
                    ) {
                        showFileImporter = true
                    }

                    DisclosureGroup(isExpanded: $showPasteFallback) {
                        TextEditor(text: $viewModel.restoreKitJson)
                            .font(.system(.caption, design: .monospaced))
                            .scrollContentBackground(.hidden)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                            .frame(minHeight: 110)
                            .padding(8)
                            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 10))
                            .padding(.top, 6)
                    } label: {
                        Text("Advanced: Paste backup text instead")
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }

                    PostkeyInputBox("Backup Password") {
                        SecureField("Enter your backup password", text: $viewModel.restorePassphrase)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }
                }

                if let err = viewModel.errorMessage {
                    PostkeyBanner(.error, title: "Couldn't restore wallet", message: err)
                }
            } footer: {
                StickyActionBar {
                    PostkeyPrimaryButton("Restore & Lock with Face ID", icon: "faceid", isLoading: viewModel.isBusy) {
                        Task {
                            await viewModel.restoreOfflineFromKit()
                            if viewModel.errorMessage == nil {
                                dismiss()
                            }
                        }
                    }
                    .disabled(viewModel.isBusy)
                }
            }
            .navigationTitle("Restore Wallet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        viewModel.loadBackupFileForRestore(url: url)
                    }
                case .failure(let error):
                    viewModel.errorMessage = "Could not open backup file: \(error.localizedDescription)"
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
