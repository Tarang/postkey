import SwiftUI
import UniformTypeIdentifiers

public struct OnboardingView: View {
    @Bindable public var viewModel: OnboardingViewModel

    @State private var showRestore = false
    @State private var showReset = false
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .largeTitle) private var headlineSize: CGFloat = 40

    public var body: some View {
        NavigationStack {
            Group {
                switch viewModel.step {
                case .welcome:
                    welcome
                case .setupStandardPassword:
                    password
                case .setupSmartWallet:
                    ledger
                case .saveAndVerifyBackup:
                    BackupSetup(viewModel: viewModel) { showReset = true }
                }
            }
            .foregroundStyle(PostkeyTheme.textPrimary)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(viewModel.step == .welcome ? .hidden : .visible, for: .navigationBar)
            .toolbar {
                if viewModel.step == .setupStandardPassword || viewModel.step == .setupSmartWallet {
                    ToolbarItem(placement: .topBarLeading) {
                        BackButton { viewModel.goBack() }
                            .disabled(viewModel.isBusy)
                    }
                }
            }
            .sheet(isPresented: $showRestore, onDismiss: {
                viewModel.restorePassphrase = ""
                viewModel.restoreKitJson = ""
                viewModel.restoreFileName = nil
                viewModel.errorMessage = nil
            }) {
                BackupImportSheet(
                    backup: $viewModel.restoreKitJson, fileName: $viewModel.restoreFileName,
                    password: $viewModel.restorePassphrase, error: $viewModel.errorMessage,
                    isBusy: viewModel.isBusy, replacingWallet: false,
                    open: viewModel.loadBackupFileForRestore,
                    restore: { await viewModel.restoreOfflineFromKit() }
                )
            }
            .confirmationDialog("Start over?", isPresented: $showReset, titleVisibility: .visible) {
                Button("Remove unfinished wallet", role: .destructive) {
                    viewModel.resetUnverifiedWalletAndGoBack()
                }
                Button("Keep setting up", role: .cancel) {}
            } message: {
                Text("This removes the unfinished wallet from this iPhone. You’ll need its backup and password to restore it.")
            }
        }
        .tint(PostkeyTheme.accent)
    }

    // MARK: - Welcome

    private var welcome: some View {
        GeometryReader { bounds in
            let split = bounds.postkeyDivision
            let horizontal = split.map { $0.width < $0.height } ?? (bounds.size.width >= 600 && !typeSize.isAccessibilitySize)
            let compact = bounds.size.height < 690 || typeSize.isAccessibilitySize
            let pane = max(0, (split.map { $0.width > $0.height ? $0.minY : bounds.size.height } ?? bounds.size.height) - 48)
            let artHeight = min(horizontal ? 430 : 375, max(112, pane * (horizontal ? 0.72 : compact ? 0.33 : 0.46)))

            AdaptiveColumns {
                VStack(spacing: 6) {
                    HStack {
                        PostkeyWordmark()
                        Spacer()
                        Menu {
                            Button { start(.smartAccountP256) } label: {
                                Label("Create a wallet with Ledger recovery", systemImage: "key")
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                                .font(.title2.weight(.medium))
                                .foregroundStyle(PostkeyTheme.textPrimary)
                                .frame(width: 44, height: 44)
                                .contentShape(Rectangle())
                        }
                        .accessibilityLabel("More wallet options")
                    }
                    PostkeyHero()
                        .frame(maxWidth: .infinity)
                        .frame(height: artHeight)
                        .accessibilityHidden(true)
                }
                .frame(minHeight: horizontal ? pane : 0)
            } detail: {
                VStack(alignment: .leading, spacing: compact ? 20 : 32) {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("You approve\nevery payment.")
                            .font(.system(size: bounds.size.width < 360 ? headlineSize * 0.82 : headlineSize, weight: .bold))
                            .tracking(-1.1)
                            .accessibilityAddTraits(.isHeader)
                        Text("Connect Grok Bot or Claude with a scan. Review each request before money moves.")
                            .font(.body)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                            .lineSpacing(2)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    VStack(spacing: 10) {
                        PostkeyPrimaryButton("Create a new wallet") { start(.standardEOA) }
                        PostkeySecondaryButton("Restore a Postkey backup") {
                            viewModel.errorMessage = nil
                            showRestore = true
                        }
                        NavigationLink {
                            PolygonAddressView(current: nil, preferences: RpcPreferences())
                        } label: {
                            Text("Check a Polygon address").font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity, minHeight: 44)
                        }
                    }
                }
                .frame(maxWidth: .infinity, minHeight: horizontal ? pane : 0, alignment: .leading)
            }
        }
    }

    private func start(_ mode: PocketMode) {
        viewModel.selectedMode = mode
        viewModel.proceedFromWelcome()
    }

    private var password: some View {
        AdaptiveColumns {
            SetupHeading(
                icon: "lock", step: 1,
                title: "A new wallet\nfor this iPhone.",
                subtitle: "You’ll get a new address. Your other wallets stay separate. Use a fresh password to protect your Postkey backup."
            )
        } detail: {
            BackupPasswordFields(password: $viewModel.recoveryPassphrase, confirmation: $viewModel.confirmPassphrase)
            Text("Save this password in a password manager. Postkey can’t reset it.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            SetupError(title: "Couldn’t create your wallet", message: viewModel.errorMessage)
            PostkeyPrimaryButton("Create new wallet", isLoading: viewModel.isBusy) {
                Task { await viewModel.createStandardPocket() }
            }
            .disabled(BackupInput.newPasswordIssue(viewModel.recoveryPassphrase) != nil || viewModel.recoveryPassphrase != viewModel.confirmPassphrase)
        }
        .disabled(viewModel.isBusy)
        .navigationTitle("New wallet")
    }

    // MARK: - Ledger recovery

    private var ledger: some View {
        AdaptiveColumns {
            SetupHeading(
                icon: "key.fill",
                title: "A new wallet with Ledger recovery",
                subtitle: "Your iPhone approves payments. Your Ledger can recover this new wallet. You’ll need a deployed Postkey account factory."
            )
        } detail: {
            PostkeyCard {
                addressInput("Ledger recovery address", value: $viewModel.ledgerBackupOwnerAddress)
                Text("Check this Ethereum address on your Ledger. Its owner can recover your wallet.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                Divider()
                addressInput("Account factory address", value: $viewModel.smartAccountFactoryAddress)
                Text("Use the contract address from your PostkeyAccountFactory deployment.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            SetupError(title: "Couldn’t create your smart wallet", message: viewModel.errorMessage)
            PostkeyPrimaryButton("Create smart wallet", icon: "key", isLoading: viewModel.isBusy) {
                viewModel.createSmartPocket()
            }
        }
        .disabled(viewModel.isBusy)
        .navigationTitle("Ledger setup")
    }

    private func addressInput(_ title: String, value: Binding<String>) -> some View {
        PostkeyInputBox(title) {
            TextField("0x…", text: value, axis: .vertical)
                .font(.system(.callout, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel(title)
        }
    }
}

// Only shown when making a new backup. Restoring an older backup accepts
// the exact original password, including passwords created before this check.
struct BackupPasswordFields: View {
    @Binding var password: String
    @Binding var confirmation: String
    @FocusState private var confirming: Bool
    @State private var clearedWords = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PostkeyInputBox("New backup password") {
                SecureField("At least 12 characters", text: $password)
                    .textContentType(.newPassword)
                    .submitLabel(.next)
                    .onSubmit { confirming = true }
                    .accessibilityLabel("New backup password")
            }
            if clearedWords {
                PostkeyBanner(.warning, title: "Recovery words removed", message: BackupInput.recoveryWordsHint)
            } else {
                Text("Never enter another wallet’s recovery words here.")
                    .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
            }
            PostkeyInputBox("Confirm password") {
                SecureField("Enter it again", text: $confirmation)
                    .textContentType(.newPassword)
                    .focused($confirming)
                    .submitLabel(.done)
                    .accessibilityLabel("Confirm password")
            }
            if !confirmation.isEmpty {
                if let issue = BackupInput.newPasswordIssue(password) {
                    Text(issue).font(.footnote).foregroundStyle(PostkeyTheme.coral)
                } else if confirmation != password {
                    Text("The passwords don’t match.").font(.footnote).foregroundStyle(PostkeyTheme.coral)
                } else {
                    Label("Passwords match", systemImage: "checkmark")
                        .font(.footnote.weight(.medium)).foregroundStyle(PostkeyTheme.emerald)
                }
            }
        }
        .privacySensitive()
        .onChange(of: password) { _, value in checkInput(value) }
        .onChange(of: confirmation) { _, value in checkInput(value) }
    }

    private func checkInput(_ value: String) {
        guard !value.isEmpty else { return }
        clearedWords = BackupInput.looksLikeRecoveryWords(value)
        if clearedWords {
            password = ""
            confirmation = ""
            confirming = false
        }
    }
}

// MARK: - Save, resume and verify

private struct BackupSetup: View {
    @Bindable var viewModel: OnboardingViewModel
    let requestReset: () -> Void

    @State private var showExporter = false
    @State private var showImporter = false
    @State private var copied = false
    @State private var newPassword = ""
    @State private var confirmation = ""
    @State private var importedBackup: String?
    @State private var fileName: String?

    private var verifying: Bool { viewModel.hasSavedBackupFile || importedBackup != nil }

    var body: some View {
        AdaptiveColumns {
            if verifying {
                SetupHeading(
                    icon: "checkmark.shield.fill", step: 3,
                    title: "Check your backup",
                    subtitle: "Enter your password to check that your backup opens the wallet you just created."
                )
            } else {
                SetupHeading(
                    icon: "doc.badge.arrow.up.fill", step: 2,
                    title: "Save your backup",
                    subtitle: "Keep this file somewhere you can reach if you lose your iPhone. Store your password separately."
                )
            }
        } detail: {
            if verifying {
                verification
            } else if viewModel.generatedRecoveryKitJson != nil {
                save
            } else {
                resume
            }
            SetupError(title: "Couldn’t finish setup", message: viewModel.errorMessage)
        }
        .id(verifying)
        .disabled(viewModel.isBusy)
        .navigationTitle("New wallet")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                BackButton {
                    if verifying {
                        importedBackup = nil
                        fileName = nil
                        copied = false
                        viewModel.verificationReentryPassphrase = ""
                        viewModel.hasSavedBackupFile = false
                        viewModel.errorMessage = nil
                    } else {
                        requestReset()
                    }
                }
                .disabled(viewModel.isBusy)
            }
        }
        .fileExporter(
            isPresented: $showExporter,
            document: PostkeyBackupDocument(content: viewModel.generatedRecoveryKitJson ?? ""),
            contentType: .data,
            defaultFilename: "Postkey-Backup.postkey"
        ) { result in
            do {
                fileName = try result.get().lastPathComponent
                viewModel.hasSavedBackupFile = true
                viewModel.errorMessage = nil
            } catch {
                viewModel.errorMessage = "Couldn’t save the file. \(error.localizedDescription)"
            }
        }
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.item]) { result in
            do {
                let url = try result.get()
                let file = try SafeBackupFileReader.readUtf8File(url: url)
                if let issue = BackupInput.kitIssue(file) {
                    viewModel.errorMessage = issue
                    return
                }
                importedBackup = file
                fileName = url.lastPathComponent
                newPassword = ""
                confirmation = ""
                viewModel.verificationReentryPassphrase = ""
                viewModel.errorMessage = nil
            } catch {
                viewModel.errorMessage = "Couldn’t open the file. \(error.localizedDescription)"
            }
        }
    }

    @ViewBuilder private var save: some View {
        PostkeyCard {
            BackupFileLabel(name: "Postkey-Backup.postkey")
            Divider()
            Text("Never send this file in a chat or share it with an AI app.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
        }
        PostkeyPrimaryButton("Save to Files", icon: "square.and.arrow.down") {
            showExporter = true
        }
        DisclosureGroup("Save as text instead") {
            VStack(alignment: .leading, spacing: 12) {
                Text("Paste the encrypted backup into a private note in your password manager. The copy stays on this iPhone for two minutes.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                PostkeySecondaryButton(copied ? "Copy again" : "Copy backup text", icon: "doc.on.doc") {
                    guard let kit = viewModel.generatedRecoveryKitJson else { return }
                    SensitivePasteboard.copy(kit, ttlSeconds: 120)
                    copied = true
                }
                if copied {
                    PostkeySecondaryButton("I saved the text", icon: "checkmark") {
                        viewModel.errorMessage = nil
                        viewModel.hasSavedBackupFile = true
                    }
                }
            }
            .padding(.top, 10)
        }
        .font(.subheadline.weight(.medium))
        .frame(minHeight: 44)
    }

    @ViewBuilder private var resume: some View {
        PostkeyCard {
            Text("Already saved a copy?").font(.headline)
            Text("Choose your wallet’s backup file to finish setup.")
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
            PostkeyPrimaryButton("Choose backup file", icon: "folder") { showImporter = true }
        }
        PostkeyCard {
            Text("Need a new file?").font(.headline)
            Text("Choose a password for a fresh copy of this wallet’s backup.")
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
            BackupPasswordFields(password: $newPassword, confirmation: $confirmation)
            PostkeySecondaryButton("Make a new backup", icon: "lock") {
                let password = newPassword
                newPassword = ""
                confirmation = ""
                Task { await viewModel.regenerateUnverifiedBackupWithFaceID(passphrase: password) }
            }
            .disabled(BackupInput.newPasswordIssue(newPassword) != nil || confirmation != newPassword)
            if viewModel.isBusy { ProgressView("Preparing backup…") }
        }
    }

    @ViewBuilder private var verification: some View {
        PostkeyCard {
            BackupFileLabel(name: fileName ?? "Backup text")
            Divider()
            PostkeyInputBox("Backup password") {
                SecureField("Enter your password", text: $viewModel.verificationReentryPassphrase)
                    .textContentType(.password)
            }
        }
        PostkeyPrimaryButton("Verify and open wallet", icon: "checkmark", isLoading: viewModel.isBusy) {
            Task { await viewModel.verifyBackupBeforeFunding(overrideKitJson: importedBackup) }
        }
        .disabled(viewModel.verificationReentryPassphrase.isEmpty)
        Button(importedBackup == nil ? "Check a saved file instead" : "Choose another file") {
            showImporter = true
        }
        .font(.subheadline.weight(.semibold))
        .frame(maxWidth: .infinity, minHeight: 44)
    }
}

private struct SetupError: View {
    let title: String
    let message: String?

    var body: some View {
        if let message {
            PostkeyBanner(.error, title: title, message: message)
        }
    }
}

private struct BackButton: View {
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Label("Back", systemImage: "chevron.left").labelStyle(.iconOnly)
        }
    }
}

// MARK: - Private file import used for setup and recovery

struct BackupImportSheet: View {
    @Binding var backup: String
    @Binding var fileName: String?
    @Binding var password: String
    @Binding var error: String?
    let isBusy: Bool
    let replacingWallet: Bool
    let open: (URL) -> Void
    let restore: () async -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var showImporter = false
    @State private var useText = false
    @State private var confirmReplacement = false

    private var hasBackup: Bool { !backup.isEmpty && BackupInput.kitIssue(backup) == nil }

    var body: some View {
        NavigationStack {
            AdaptiveColumns {
                SetupHeading(
                    icon: "doc.badge.arrow.up",
                    title: "Open your Postkey backup",
                    subtitle: "Choose the encrypted file or text you saved in Postkey. You can restore it offline."
                )
                Label {
                    Text("Recovery words from Phantom or another wallet won’t work here. Keep them private.")
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "hand.raised")
                }
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
            } detail: {
                Picker("Backup type", selection: $useText) {
                    Text("File").tag(false)
                    Text("Encrypted text").tag(true)
                }
                .pickerStyle(.segmented)
                .onChange(of: useText) { _, _ in clearSelection() }

                if useText {
                    PostkeyInputBox("Encrypted backup text") {
                        SecureField("Paste Postkey backup", text: $backup)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .privacySensitive()
                            .onChange(of: backup) { _, value in
                                guard !value.isEmpty else { return }
                                password = ""
                                error = BackupInput.kitIssue(value)
                                if error != nil { backup = "" }
                            }
                    }
                } else {
                    if hasBackup, let fileName { BackupFileLabel(name: fileName) }
                    if hasBackup {
                        PostkeySecondaryButton("Choose another file", icon: "folder") { showImporter = true }
                    } else {
                        PostkeyPrimaryButton("Choose a backup file", icon: "folder") { showImporter = true }
                    }
                }

                if hasBackup {
                    PostkeyInputBox("Original backup password") {
                        SecureField("Enter password", text: $password)
                            .textContentType(.password)
                            .privacySensitive()
                    }
                }
                SetupError(title: "Couldn’t open this backup", message: error)
                if hasBackup {
                    PostkeyPrimaryButton("Restore wallet", isLoading: isBusy) {
                        if replacingWallet { confirmReplacement = true }
                        else { submit() }
                    }
                    .disabled(password.isEmpty)
                    .alert("Replace the wallet on this iPhone?", isPresented: $confirmReplacement) {
                        Button("Replace wallet", role: .destructive) { submit() }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Save your current backup and password first. A different wallet will need new connections. Restoring won’t revoke apps on the old wallet.")
                    }
                }
            }
            .disabled(isBusy)
            .interactiveDismissDisabled(isBusy)
            .navigationTitle("Restore")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(isBusy)
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.item]) { result in
                do {
                    let url = try result.get()
                    clearSelection()
                    open(url)
                    if error == nil, let issue = BackupInput.kitIssue(backup) {
                        clearSelection()
                        error = issue
                    }
                } catch {
                    self.error = "Couldn’t open the file. \(error.localizedDescription)"
                }
            }
        }
    }

    private func clearSelection() {
        fileName = nil
        backup = ""
        password = ""
        error = nil
    }

    private func submit() {
        guard hasBackup, !password.isEmpty, !isBusy else { return }
        Task {
            await restore()
            if error == nil { dismiss() }
        }
    }
}

struct BackupFileLabel: View {
    let name: String

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "lock.doc.fill")
                .font(.largeTitle.weight(.medium))
                .foregroundStyle(PostkeyTheme.accent)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: name).font(.headline)
                Text("Encrypted Postkey backup")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

struct SetupHeading: View {
    let icon: String
    var step: Int?
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let step {
                HStack(spacing: 10) {
                    HStack(spacing: 4) {
                        ForEach(1...3, id: \.self) { index in
                            Capsule()
                                .fill(index <= step ? PostkeyTheme.accent : PostkeyTheme.border)
                                .frame(width: 18, height: 5)
                        }
                    }
                    .accessibilityHidden(true)
                    Text("Step \(step) of 3")
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            } else {
                Image(systemName: icon)
                    .font(.largeTitle.weight(.medium))
                    .foregroundStyle(PostkeyTheme.accent)
                    .accessibilityHidden(true)
            }
            Text(title)
                .font(.largeTitle.bold())
                .tracking(-0.9)
                .foregroundStyle(PostkeyTheme.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle)
                .font(.body)
                .lineSpacing(2)
                .foregroundStyle(PostkeyTheme.textSecondary)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.bottom, 6)
    }
}
