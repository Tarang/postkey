import SwiftUI
import UniformTypeIdentifiers

public struct OnboardingView: View {
    @Bindable public var viewModel: OnboardingViewModel

    @State private var showRestore = false
    @State private var showReset = false
    @Environment(\.dynamicTypeSize) private var typeSize
    @FocusState private var confirmPassword: Bool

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
            let space = bounds.size.height
            let compact = space < 680
            let split = bounds.postkeyDivision
            let wide = split.map { $0.width < $0.height } ?? (bounds.size.width >= 600 && !typeSize.isAccessibilitySize)
            let tall = split.map { $0.width > $0.height } ?? false
            let pane = tall ? (split?.minY ?? 0) - 24 : space - 48
            let artworkHeight = max(124, min(wide || tall ? 410 : 340, pane * (wide || tall ? 0.66 : 0.39)))

            AdaptiveColumns {
                VStack(alignment: .leading, spacing: compact ? 16 : 24) {
                    PostkeyWordmark()
                    WelcomePass()
                        .frame(height: artworkHeight)
                }
                .frame(minHeight: wide ? max(0, pane) : 0)
            } detail: {
                VStack(alignment: .leading, spacing: compact ? 18 : 28) {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Approve payments on your iPhone.")
                            .font(.system(.largeTitle, design: .rounded, weight: .bold))
                            .tracking(-0.8)
                            .accessibilityAddTraits(.isHeader)
                        Text("Create or restore a wallet. To connect Grok Bot or Claude, scan the QR code in your browser.")
                            .foregroundStyle(PostkeyTheme.textSecondary)
                            .lineSpacing(3)
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    VStack(spacing: 10) {
                        PostkeyPrimaryButton("Create a wallet", icon: "plus") { start(.standardEOA) }
                        PostkeySecondaryButton("Restore from backup", icon: "arrow.counterclockwise") {
                            viewModel.errorMessage = nil
                            showRestore = true
                        }
                        Button("Use a Ledger for recovery") { start(.smartAccountP256) }
                            .font(.subheadline.weight(.medium))
                            .frame(minHeight: 44)
                    }
                }
                .frame(minHeight: wide ? max(0, pane) : 0)
            }
        }
    }

    private func start(_ mode: PocketMode) {
        viewModel.selectedMode = mode
        viewModel.proceedFromWelcome()
    }

    // MARK: - Standard wallet

    private var password: some View {
        AdaptiveColumns {
            SetupHeading(
                icon: "lock.fill", step: 1,
                title: "Set a backup password",
                subtitle: "If you lose this iPhone, you’ll need your backup file and this password to get your wallet back."
            )
        } detail: {
            PostkeyCard {
                PostkeyInputBox("Backup password") {
                    SecureField("At least 12 characters", text: $viewModel.recoveryPassphrase)
                        .textContentType(.newPassword)
                        .submitLabel(.next)
                        .onSubmit { confirmPassword = true }
                }
                PostkeyInputBox("Confirm password") {
                    SecureField("Enter it again", text: $viewModel.confirmPassphrase)
                        .textContentType(.newPassword)
                        .focused($confirmPassword)
                        .submitLabel(.done)
                }
                if !viewModel.recoveryPassphrase.isEmpty {
                    let longEnough = viewModel.recoveryPassphrase.count >= 12
                    let matches = viewModel.confirmPassphrase == viewModel.recoveryPassphrase
                    Label(longEnough ? "12 or more characters" : viewModel.passwordStrengthLabel,
                          systemImage: longEnough ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(longEnough ? PostkeyTheme.emerald : PostkeyTheme.textSecondary)
                        .font(.footnote.weight(.medium))
                    Label(matches ? "Passwords match" : "Enter the same password twice",
                          systemImage: matches ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(matches ? PostkeyTheme.emerald : PostkeyTheme.textSecondary)
                        .font(.footnote.weight(.medium))
                }
            }
            Text("Save the password in a password manager. Postkey can’t reset it.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
            SetupError(title: "Couldn’t create your wallet", message: viewModel.errorMessage)
            PostkeyPrimaryButton("Create wallet", icon: "lock", isLoading: viewModel.isBusy) {
                Task { await viewModel.createStandardPocket() }
            }
            .disabled(viewModel.recoveryPassphrase.count < 12 || viewModel.recoveryPassphrase != viewModel.confirmPassphrase)
        }
        .disabled(viewModel.isBusy)
        .navigationTitle("New wallet")
    }

    // MARK: - Ledger recovery

    private var ledger: some View {
        AdaptiveColumns {
            SetupHeading(
                icon: "key.fill",
                title: "Recover with Ledger",
                subtitle: "Approve payments with your iPhone and use your Ledger for recovery. You’ll need your Ledger and a deployed Postkey account factory."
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

// MARK: - Save, resume and verify

private struct BackupSetup: View {
    @Bindable var viewModel: OnboardingViewModel
    let requestReset: () -> Void

    @State private var showExporter = false
    @State private var showImporter = false
    @State private var copied = false
    @State private var newPassword = ""
    @State private var importedBackup: String?
    @State private var fileName: String?

    private var verifying: Bool { viewModel.hasSavedBackupFile || importedBackup != nil }

    var body: some View {
        AdaptiveColumns {
            if verifying {
                SetupHeading(
                    icon: "checkmark.shield.fill", step: 3,
                    title: "Check your backup",
                    subtitle: "Enter your password one last time to make sure you can recover this wallet."
                )
            } else {
                SetupHeading(
                    icon: "doc.badge.arrow.up.fill", step: 2,
                    title: "Save your backup",
                    subtitle: "Choose a private place you can reach if you lose this iPhone. Keep the password separate from the file."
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
                importedBackup = try SafeBackupFileReader.readUtf8File(url: url)
                fileName = url.lastPathComponent
                newPassword = ""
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
            PostkeyInputBox("Backup password") {
                SecureField("At least 12 characters", text: $newPassword)
                    .textContentType(.newPassword)
            }
            PostkeySecondaryButton("Make a new backup", icon: "lock.open") {
                let password = newPassword
                newPassword = ""
                Task { await viewModel.regenerateUnverifiedBackupWithFaceID(passphrase: password) }
            }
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
        Text("Keep savings separate. Only add what you plan to spend.")
            .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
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

    var body: some View {
        NavigationStack {
            AdaptiveColumns {
                SetupHeading(icon: "arrow.counterclockwise",
                             title: "Restore your wallet",
                             subtitle: "Open your saved backup and enter its password. You can do this offline.")
            } detail: {
                PostkeyCard {
                    Picker("Backup type", selection: $useText) {
                        Text("File").tag(false)
                        Text("Text").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: useText) { _, _ in
                        fileName = nil
                        backup = ""
                        error = nil
                    }
                    if useText {
                        PostkeyInputBox("Encrypted backup text") {
                            SecureField("Paste backup text", text: $backup)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .privacySensitive()
                        }
                    } else {
                        if let fileName { BackupFileLabel(name: fileName) }
                        PostkeySecondaryButton(fileName == nil ? "Choose backup file" : "Choose another file", icon: "folder") {
                            showImporter = true
                        }
                    }
                    PostkeyInputBox("Backup password") {
                        SecureField("Enter password", text: $password)
                            .textContentType(.password)
                    }
                }
                SetupError(title: "Couldn’t restore your wallet", message: error)
                PostkeyPrimaryButton("Restore wallet", icon: "lock.open", isLoading: isBusy) {
                    if replacingWallet {
                        confirmReplacement = true
                    } else {
                        submit()
                    }
                }
                .disabled(backup.isEmpty || password.isEmpty)
                .alert("Replace the wallet on this iPhone?", isPresented: $confirmReplacement) {
                    Button("Restore wallet", role: .destructive) { submit() }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Save your current backup and password first. A different wallet will need new connections. Restoring won’t revoke apps on the old wallet.")
                }
            }
            .disabled(isBusy)
            .interactiveDismissDisabled(isBusy)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(isBusy)
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.item]) { result in
                fileName = nil
                backup = ""
                do {
                    open(try result.get())
                } catch {
                    self.error = "Couldn’t open the file. \(error.localizedDescription)"
                }
            }
        }
    }

    private func submit() {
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
            Image(systemName: "doc.fill")
                .font(.system(size: 30, weight: .medium))
                .foregroundStyle(.white)
                .frame(width: 50, height: 60)
                .background(
                    LinearGradient(colors: [PostkeyTheme.indigo, PostkeyTheme.ink],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 14)
                )
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text(name).font(.headline)
                Label("Encrypted backup", systemImage: "lock.fill")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct WelcomePass: View {
    var body: some View {
        GeometryReader { bounds in
            let width = min(bounds.size.width * 0.64, bounds.size.height * 1.12)
            let pass = RoundedRectangle(cornerRadius: width * 0.09, style: .continuous)
            ZStack {
                LinearGradient(colors: [PostkeyTheme.ink, PostkeyTheme.indigo.opacity(0.8), PostkeyTheme.ink],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                PostkeyWave().opacity(0.75)
                pass.fill(LinearGradient(colors: [.white, PostkeyTheme.periwinkle],
                                         startPoint: .topTrailing, endPoint: .bottomLeading))
                    .frame(width: width, height: width * 0.625)
                    .rotationEffect(.degrees(9))
                    .offset(y: -width * 0.064)
                ZStack {
                    LinearGradient(colors: [PostkeyTheme.indigo, PostkeyTheme.ink],
                                   startPoint: .topLeading, endPoint: .bottomTrailing)
                    PostkeyWave()
                        .scaleEffect(1.35).offset(y: width * 0.18)
                    PostkeyMark()
                        .foregroundStyle(.white)
                        .frame(width: width * 0.17, height: width * 0.17)
                        .padding(width * 0.085)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
                .frame(width: width, height: width * 0.625)
                .clipShape(pass)
                .overlay(pass.strokeBorder(.white.opacity(0.5), lineWidth: 1))
                .rotationEffect(.degrees(-8))
                .offset(y: width * 0.05)
                .shadow(color: PostkeyTheme.ink.opacity(0.36), radius: 14, y: 10)

                Image(systemName: "checkmark")
                    .font(.system(size: width * 0.11, weight: .bold, design: .rounded))
                    .foregroundStyle(PostkeyTheme.indigo)
                    .frame(width: width * 0.25, height: width * 0.25)
                    .background(.white, in: Circle())
                    .overlay(Circle().stroke(.white.opacity(0.35), lineWidth: 7))
                    .offset(x: width * 0.44, y: width * 0.22)
            }
        }
        .background(PostkeyTheme.ink)
        .clipShape(RoundedRectangle(cornerRadius: 32, style: .continuous))
        .accessibilityHidden(true)
    }
}

struct SetupHeading: View {
    let icon: String
    var step: Int?
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 16) {
                Image(systemName: icon)
                    .font(.title2.weight(.medium))
                    .foregroundStyle(PostkeyTheme.accent)
                    .frame(width: 54, height: 54)
                    .background(PostkeyTheme.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: 17))
                    .accessibilityHidden(true)
                if let step {
                    HStack(spacing: 5) {
                        ForEach(1...3, id: \.self) { index in
                            Capsule()
                                .fill(index <= step ? PostkeyTheme.accent : PostkeyTheme.border)
                                .frame(height: 5)
                        }
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Step \(step) of 3")
                }
            }
            Text(title)
                .font(.system(.largeTitle, design: .rounded, weight: .bold))
                .tracking(-0.65)
                .foregroundStyle(PostkeyTheme.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle)
                .font(.body)
                .lineSpacing(3)
                .foregroundStyle(PostkeyTheme.textSecondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}
