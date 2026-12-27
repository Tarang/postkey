import SwiftUI
import UIKit
import UserNotifications

public struct SettingsView: View {
    public let container: AppContainer
    public var freezeVM: PanicFreezeViewModel?
    @Environment(\.ledgerProfile) private var profile
    @State private var historyVM: HistoryRecoveryViewModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @State private var isRegistering = false
    @State private var showWallets = false

    public init(container: AppContainer, freezeVM: PanicFreezeViewModel? = nil, historyVM: HistoryRecoveryViewModel? = nil) {
        self.container = container
        self.freezeVM = freezeVM
        _historyVM = State(initialValue: historyVM ?? HistoryRecoveryViewModel(container: container))
    }

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                profileHeader
                walletSettings
            } detail: {
                connectionSettings
                advancedSettings
            }
            .navigationTitle("Settings")
            .sheet(isPresented: $showWallets) { WalletSwitcherView() }
            .task(id: scenePhase) {
                if scenePhase == .active {
                    await container.pushManager.refreshAuthorizationStatus()
                }
            }
        }
    }

    @ViewBuilder private var profileHeader: some View {
        if let pocket = container.policyStore.pocketConfig {
            NavigationLink {
                ReceiveView(container: container)
            } label: {
                HStack(spacing: 14) {
                    PostkeyMark()
                        .foregroundStyle(PostkeyTheme.ink)
                        .frame(width: 28, height: 28)
                        .frame(width: 56, height: 56)
                        .background(PostkeyTheme.flame, in: Circle())
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(verbatim: profile?.activeName ?? (pocket.pocketMode == .standardEOA ? "My wallet" : "Smart wallet"))
                            .font(.title2.bold()).tracking(-0.45)
                        Text(verbatim: PostkeyAddressPill(pocket.pocketAddress).compactAddress)
                            .font(.subheadline.monospaced())
                            .foregroundStyle(PostkeyTheme.textSecondary)
                            .accessibilityLabel(Text(verbatim: pocket.pocketAddress).speechSpellsOutCharacters())
                            .privacySensitive()
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "qrcode")
                        .font(.title2.weight(.medium))
                        .accessibilityHidden(true)
                }
                .padding(.vertical, 6)
                .contentShape(Rectangle())
                .accessibilityElement(children: .combine)
                .accessibilityHint("Show the full address and QR code.")
            }
            .buttonStyle(PostkeyPressStyle())
        }
    }

    private var walletSettings: some View {
        section("Protection") {
            NavigationLink {
                SpendingLimitsView(container: container)
            } label: {
                row("Spending limits", icon: "gauge.with.dots.needle.33percent", detail: "Daily total and fees on this iPhone")
            }
            separator
            if container.policyStore.pocketConfig?.ledgerChainID != nil {
                NavigationLink {
                    LedgerWalletView(container: container)
                } label: {
                    row("Ledger controls", icon: "key.fill", detail: "On-chain limits, expiry and recovery")
                }
                separator
            }
            NavigationLink {
                WalletBackupView(viewModel: historyVM)
            } label: {
                let wallet = container.policyStore.pocketConfig
                let ledger = wallet?.pocketMode == .smartAccountP256
                let ready = wallet?.isBackupVerified == true
                row("Wallet backup", icon: ledger ? "key" : "lock.doc",
                    detail: ledger ? "Recover with Ledger" : (ready ? "Save or restore a Postkey file" : "Check your backup"),
                    color: ready || ledger ? PostkeyTheme.accent : PostkeyTheme.amber)
            }
            separator
            NavigationLink {
                PanicFreezeView(viewModel: freezeVM ?? PanicFreezeViewModel(container: container))
            } label: {
                let frozen = container.policyStore.isLocallyFrozen
                row(
                    frozen ? "Wallet frozen" : "Freeze wallet",
                    icon: "snowflake",
                    detail: frozen ? "Manage the freeze" : "Pause payments, even offline",
                    color: frozen ? PostkeyTheme.coral : PostkeyTheme.textPrimary
                )
            }
        }
    }

    @ViewBuilder private var connectionSettings: some View {
        section("Wallets") {
            Button { showWallets = true } label: {
                row("Manage wallets", icon: "wallet.bifold", detail: "Add, switch or rename wallets")
            }.buttonStyle(.plain).disabled(container.isProcessingApproval)
            if let profile, !profile.isSecondary, LedgerDeployment.current != nil || profile.hasLedger {
                separator
                Button { profile.switchToLedger() } label: {
                    row(profile.hasLedger ? "Open Ledger wallet" : "Set up a Ledger wallet",
                        icon: "key", detail: "Separate balances and app connections")
                }.buttonStyle(.plain).disabled(container.isProcessingApproval)
            }
        }
        section("Apps and people") {
            NavigationLink {
                PairingScannerView(viewModel: PairingViewModel(container: container))
            } label: {
                row("Connect an app", icon: "qrcode.viewfinder", color: PostkeyTheme.accent)
            }
            separator
            Button { manageAlerts() } label: {
                row("Approval alerts", icon: "bell", detail: alertDetail,
                    accessory: canManageNotificationsInSettings ? "arrow.up.right" : "chevron.right")
            }
            .disabled(isRegistering)
            separator
            NavigationLink {
                AddressBookView(container: container)
            } label: {
                row("Contacts", icon: "person.2")
            }
        }
    }

    private var alertDetail: String {
        let manager = container.pushManager
        if isRegistering { return "Requesting permission…" }
        switch manager.authorizationStatus {
        case .denied: return "Off · Open iPhone Settings"
        case .notDetermined: return "Alerts omit amounts and addresses"
        default:
            if manager.lastRegistrationError != nil { return "Setup failed. Tap to retry." }
            if container.policyStore.pairedWorker == nil { return "Allowed. Connect an app to get alerts." }
            if !canManageNotificationsInSettings { return "Allowed. Tap to finish setup." }
            return "On · Manage in iPhone Settings"
        }
    }

    private var canManageNotificationsInSettings: Bool {
        let manager = container.pushManager
        if manager.authorizationStatus == .denied { return true }
        guard manager.authorizationStatus != .notDetermined, manager.lastRegistrationError == nil else { return false }
        if container.policyStore.pairedWorker == nil { return true }
        guard let current = manager.currentApnsTokenHex else { return false }
        return manager.lastUploadedTokenHex == current
    }

    private func manageAlerts() {
        let manager = container.pushManager
        if canManageNotificationsInSettings {
            if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                openURL(url)
            }
            return
        }
        isRegistering = true
        Task {
            defer { isRegistering = false }
            await manager.requestPermissionAndRegister()
            if manager.authorizationStatus != .denied,
               let worker = container.policyStore.pairedWorker,
               let handle = try? container.loadOrInitializeDeviceIdentity() {
                await manager.uploadTokenIfNeeded(
                    workerClient: container.workerClient, worker: worker, deviceHandle: handle
                )
            }
        }
    }

    private var advancedSettings: some View {
        DisclosureGroup {
            VStack(spacing: 0) {
                NavigationLink {
                    SecurityDetailsView(container: container)
                } label: {
                    row("Security details", icon: "lock.shield", detail: "Device information and keys")
                }
                separator
                NavigationLink {
                    NetworkSettingsView(container: container)
                } label: {
                    row("Networks", icon: "network", detail: "Providers and swap settings")
                }
            }
            .buttonStyle(.plain)
        } label: {
            Text("Advanced")
                .font(.headline)
                .foregroundStyle(PostkeyTheme.textPrimary)
                .frame(minHeight: 44)
        }
        .padding(.top, 2)
    }

    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) {
                content()
            }
            .buttonStyle(.plain)
            .padding(.horizontal, 16)
            .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
        }
    }

    private var separator: some View {
        Divider().padding(.leading, 42)
    }

    private func row(_ title: String, icon: String, detail: String? = nil, color: Color = PostkeyTheme.textPrimary,
                     accessory: String = "chevron.right") -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.title3.weight(.medium))
                .foregroundStyle(color)
                .frame(width: 30)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.body.weight(.medium))
                if let detail {
                    Text(detail)
                        .font(.footnote)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Image(systemName: accessory)
                .font(.caption.weight(.semibold))
                .foregroundStyle(PostkeyTheme.textMuted)
                .accessibilityHidden(true)
        }
        .padding(.vertical, 14)
        .frame(minHeight: 52)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

public struct NetworkSettingsView: View {
    public let container: AppContainer

    @State private var selectedChainId: UInt64 = SupportedChain.ethereumMainnet.chainId
    @State private var primaryRpcInput = ""
    @State private var secondaryRpcInput = ""
    @State private var swapGuardInput = ""
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    private var selectedChain: SupportedChain {
        SupportedChain.byChainId(selectedChainId) ?? .ethereumMainnet
    }

    public var body: some View {
        AdaptiveColumns {
            PostkeyHeading("Network providers", subtitle: "These settings apply only to the selected network.")
            Picker("Network", selection: $selectedChainId) {
                ForEach(SupportedChain.allSupported.filter { !$0.isTestnet }) { chain in
                    Text(chain.displayName).tag(chain.chainId)
                }
                Section("Test networks") {
                    ForEach(SupportedChain.allSupported.filter(\.isTestnet)) { chain in
                        Text(chain.displayName).tag(chain.chainId)
                    }
                }
            }
            .pickerStyle(.menu)
            .frame(minHeight: 44)
            .tint(PostkeyTheme.accent)
            .onChange(of: selectedChainId) { _, _ in loadChainSettings() }
            Text("Postkey checks balances and sends transactions through your primary provider. A second provider verifies transfers. Choose providers you trust.")
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        } detail: {
            VStack(alignment: .leading, spacing: 16) {
                Text("\(selectedChain.displayName) · ID \(String(selectedChain.chainId))")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                networkInput("Primary RPC", text: $primaryRpcInput)
                networkInput("Independent RPC", text: $secondaryRpcInput)
                networkInput("SwapGuard address (optional)", text: $swapGuardInput, isAddress: true)

                Text("If you run your own SwapGuard contract, enter its address to require it for swaps.")
                    .font(.footnote)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                if let statusMessage {
                    PostkeyBanner(.success, title: statusMessage)
                }
                if let errorMessage {
                    PostkeyBanner(.error, title: errorMessage)
                }
                PostkeyPrimaryButton("Save changes", icon: "checkmark") {
                    saveCustomRpcsAndSwapGuard()
                }
            }
        }
        .navigationTitle("Networks")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { loadChainSettings() }
    }

    private func networkInput(_ title: String, text: Binding<String>, isAddress: Bool = false) -> some View {
        PostkeyInputBox(title) {
            TextField(isAddress ? "0x…" : "https://…", text: text, axis: .vertical)
                .font(.system(.footnote, design: .monospaced))
                .lineLimit(1...5)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(isAddress ? .asciiCapable : .URL)
                .accessibilityLabel(title)
                .onChange(of: text.wrappedValue) { _, _ in
                    statusMessage = nil
                    errorMessage = nil
                }
        }
    }

    private func loadChainSettings() {
        statusMessage = nil
        errorMessage = nil
        let prefs = container.policyStore.state.rpcPreferences
        let chain = selectedChain
        primaryRpcInput = prefs.primaryRpc(for: chain).absoluteString
        secondaryRpcInput = prefs.secondaryRpc(for: chain).absoluteString
        swapGuardInput = prefs.swapGuardAddress(for: chain.chainId) ?? ""
    }

    private func saveCustomRpcsAndSwapGuard() {
        errorMessage = nil
        statusMessage = nil
        guard let primary = URL(string: primaryRpcInput), primary.scheme?.lowercased() == "https", primary.host != nil,
              let secondary = URL(string: secondaryRpcInput), secondary.scheme?.lowercased() == "https", secondary.host != nil else {
            errorMessage = "Enter a full HTTPS link for each RPC provider."
            return
        }
        var prefs = container.policyStore.state.rpcPreferences
        let chain = selectedChain
        let trimmedGuard = swapGuardInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedGuard.isEmpty {
            prefs.swapGuardByChain.removeValue(forKey: chain.chainId)
        } else {
            guard let checksummed = AddressFormatting.toChecksumAddress(trimmedGuard),
                  let norm = AddressFormatting.normalizeLowercase(checksummed),
                  norm != "0x0000000000000000000000000000000000000000",
                  norm != AddressFormatting.normalizeLowercase(chain.entryPointV07) else {
                errorMessage = "Check the SwapGuard address. The zero address and EntryPoint address aren’t allowed."
                return
            }
            prefs.swapGuardByChain[chain.chainId] = checksummed
        }
        prefs.customPrimaryRpcByChain[chain.chainId] = primary
        prefs.customSecondaryRpcByChain[chain.chainId] = secondary
        container.policyStore.updateRpcPreferences(prefs)
        statusMessage = "Saved changes to \(chain.displayName)."
    }
}

public struct SecurityDetailsView: View {
    public let container: AppContainer
    @State private var statusMessage: String?
    @State private var errorMessage: String?
    @State private var confirmRotation = false
    @State private var isRotating = false

    public var body: some View {
        AdaptiveColumns {
            PostkeyHeading("Wallet protection")
            detailRow("Payments", "Confirm each payment with \(container.biometricRecovery.biometryDisplayName). Changing your enrolled biometrics locks the spending key until recovery.")
            detailRow("App requests", "This iPhone uses a separate key to receive and review requests. Wallet backups exclude device keys.")
            DisclosureGroup("Encryption details") {
                VStack(alignment: .leading, spacing: 12) {
                    if let pocket = container.policyStore.pocketConfig {
                        detailRow("Wallet type", pocket.pocketMode.displayName)
                        detailRow("How keys are protected", pocket.pocketMode.hardwareGuaranteeSummary)
                    }
                    detailRow("Spending key", container.policyStore.pocketConfig?.pocketMode == .standardEOA
                              ? "Encrypted on this phone. The Secure Enclave unlocks it for signing."
                              : "Signs inside the Secure Enclave. The private key cannot be exported.")
                    detailRow("Device keys", "AfterFirstUnlockThisDeviceOnly")
                    if container.policyStore.pocketConfig?.pocketMode == .standardEOA {
                        detailRow("Backup encryption", "Argon2id (m=64 MiB, t=3, p=4, parameters bound in AAD)")
                    }
                    detailRow("Message encryption", "X-Wing (ML-KEM-768 + X25519) HPKE · Encrypt-then-Sign")
                    detailRow("Device signatures", "LAMPS Composite (Ed25519 + ML-DSA-65)")
                }.padding(.top, 10)
            }.font(.subheadline.weight(.medium))
        } detail: {
            VStack(alignment: .leading, spacing: 16) {
                PostkeyHeading("This iPhone")
                if let worker = container.policyStore.pairedWorker {
                    detailRow("Requests from", worker.workerURL.host ?? worker.workerId)
                }
                DisclosureGroup("Device details") {
                    VStack(alignment: .leading, spacing: 12) {
                        if let handle = container.cachedDeviceHandle {
                            detailRow("Device ID", handle.deviceId)
                            detailRow("Device key version", "v\(handle.kemKeyVersion)")
                        }
                        if let worker = container.policyStore.pairedWorker {
                            detailRow("Server ID", worker.workerId)
                            detailRow("Server fingerprint", worker.workerPubFingerprint)
                        }
                        detailRow("APNs environment", container.pushManager.isSandboxEnvironment ? "Sandbox (Debug)" : "Production (Release)")
                        detailRow("APNs token", container.pushManager.currentApnsTokenHex.map { "\($0.prefix(12))…" } ?? "Not registered")
                    }.padding(.top, 10)
                }.font(.subheadline.weight(.medium))

                if let statusMessage {
                    PostkeyBanner(.success, title: statusMessage)
                }
                if let errorMessage {
                    PostkeyBanner(.error, title: errorMessage)
                }

                PostkeySecondaryButton("Rotate device key", icon: "arrow.triangle.2.circlepath") {
                    confirmRotation = true
                }
                .disabled(isRotating)
                .alert("Rotate device key?", isPresented: $confirmRotation) {
                    Button("Rotate key") { Task { await rotateKem() } }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("This replaces the encryption key for messages. Your spending key stays the same. Keep your iPhone online until the update finishes.")
                }
            }
        }
        .navigationTitle("Security details")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.subheadline.weight(.semibold))
            Text(value)
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
                .textSelection(.enabled)
        }
    }

    private func rotateKem() async {
        guard !isRotating else { return }
        isRotating = true
        defer { isRotating = false }
        errorMessage = nil
        statusMessage = nil
        do {
            try await container.rotateDeviceKem()
            statusMessage = "Device key updated."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
