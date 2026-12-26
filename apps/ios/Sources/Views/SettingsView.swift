import SwiftUI
import UIKit
import UserNotifications

public struct SettingsView: View {
    public let container: AppContainer
    public var freezeVM: PanicFreezeViewModel?
    @State private var historyVM: HistoryRecoveryViewModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @State private var isRegistering = false

    public init(container: AppContainer, freezeVM: PanicFreezeViewModel? = nil, historyVM: HistoryRecoveryViewModel? = nil) {
        self.container = container
        self.freezeVM = freezeVM
        _historyVM = State(initialValue: historyVM ?? HistoryRecoveryViewModel(container: container))
    }

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                profile
                walletSettings
            } detail: {
                connectionSettings
                transferSettings
            }
            .navigationTitle("Settings")
            .task(id: scenePhase) {
                if scenePhase == .active {
                    await container.pushManager.refreshAuthorizationStatus()
                }
            }
        }
    }

    @ViewBuilder private var profile: some View {
        if let pocket = container.policyStore.pocketConfig {
            NavigationLink {
                ReceiveView(container: container)
            } label: {
                HStack(spacing: 14) {
                    PostkeyMark()
                        .foregroundStyle(.white)
                        .frame(width: 30, height: 30)
                        .frame(width: 60, height: 60)
                        .background(
                            LinearGradient(colors: [PostkeyTheme.indigo, PostkeyTheme.ink],
                                           startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: 20, style: .continuous)
                        )
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(pocket.pocketMode == .standardEOA ? "My wallet" : "Smart wallet")
                            .font(.title2.bold())
                        PostkeyAddressPill(pocket.pocketAddress)
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "qrcode").font(.title2)
                        .foregroundStyle(PostkeyTheme.accent)
                }
                .contentShape(Rectangle())
                .accessibilityElement(children: .combine)
                .accessibilityHint("Show your receive address and QR code.")
            }
            .buttonStyle(PostkeyPressStyle())
            .padding(.bottom, 6)
        }
    }

    private var walletSettings: some View {
        section("Protection") {
            NavigationLink {
                WalletBackupView(viewModel: historyVM)
            } label: {
                let wallet = container.policyStore.pocketConfig
                let ledger = wallet?.pocketMode == .smartAccountP256
                let ready = wallet?.isBackupVerified == true
                row("Wallet backup", icon: ledger ? "key.fill" : "lock.doc.fill",
                    detail: ledger ? "Recovery with Ledger" : (ready ? "Verified · Save or restore" : "Check your backup"),
                    color: ready ? PostkeyTheme.emerald : PostkeyTheme.amber)
            }
            Divider()
            NavigationLink {
                PanicFreezeView(viewModel: freezeVM ?? PanicFreezeViewModel(container: container))
            } label: {
                let frozen = container.policyStore.isLocallyFrozen
                row(
                    frozen ? "Wallet frozen" : "Freeze wallet",
                    icon: "snowflake",
                    detail: frozen ? "Manage the freeze" : "Pause payments, even offline",
                    color: frozen ? PostkeyTheme.coral : PostkeyTheme.cyan
                )
            }
            Divider()
            NavigationLink {
                SecurityDetailsView(container: container)
            } label: {
                row("Security details", icon: "lock.shield", detail: "Keys and device information")
            }
        }
    }

    private var connectionSettings: some View {
        section("Apps & alerts") {
            NavigationLink {
                PairingScannerView(viewModel: PairingViewModel(container: container))
            } label: {
                row("Connect an app", icon: "qrcode.viewfinder", detail: "Scan the QR code in your browser")
            }
            Divider()
            Button {
                manageAlerts()
            } label: {
                row("Approval alerts", icon: "bell.badge", detail: alertDetail)
            }
            .disabled(isRegistering)
        }
    }

    private var alertDetail: String {
        let manager = container.pushManager
        if isRegistering { return "Requesting permission…" }
        switch manager.authorizationStatus {
        case .denied: return "Off. Open iPhone Settings to enable."
        case .notDetermined: return "Get a notification without amounts or addresses."
        default:
            if manager.lastRegistrationError != nil { return "Setup failed. Tap to retry." }
            if container.policyStore.pairedWorker == nil { return "Allowed. Connect an app to get alerts." }
            if !canManageNotificationsInSettings { return "Allowed. Tap to finish setup." }
            return "On. Manage in iPhone Settings."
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

    private var transferSettings: some View {
        section("Transfers") {
            NavigationLink {
                AddressBookView(container: container)
            } label: {
                row("Contacts", icon: "person.2.fill", color: PostkeyTheme.cyan)
            }
            Divider()
            NavigationLink {
                NetworkSettingsView(container: container)
            } label: {
                row("Networks", icon: "network")
            }
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder content: @escaping () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            PostkeyCard(padding: 0) {
                VStack(alignment: .leading, spacing: 0) {
                    content()
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func row(_ title: String, icon: String, detail: String? = nil, color: Color = PostkeyTheme.accent) -> some View {
        HStack(spacing: 12) {
            PostkeyIcon(icon, color: color)
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.body.weight(.medium))
                if let detail {
                    Text(detail)
                        .font(.footnote)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(PostkeyTheme.textMuted)
                .accessibilityHidden(true)
        }
        .padding(16)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

public struct NetworkSettingsView: View {
    public let container: AppContainer

    @State private var selectedChainId: UInt64 = SupportedChain.baseSepolia.chainId
    @State private var primaryRpcInput = ""
    @State private var secondaryRpcInput = ""
    @State private var swapGuardInput = ""
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    private var selectedChain: SupportedChain {
        SupportedChain.byChainId(selectedChainId) ?? .baseSepolia
    }

    public var body: some View {
        AdaptiveColumns {
            PostkeyCard {
                Label("Network", systemImage: "network")
                    .font(.headline)
                Picker("Network", selection: $selectedChainId) {
                    ForEach(SupportedChain.allSupported) { chain in
                        Text("\(chain.displayName) (\(chain.chainId))").tag(chain.chainId)
                    }
                }
                .pickerStyle(.menu)
                .tint(PostkeyTheme.accent)
                .onChange(of: selectedChainId) { _, _ in
                    loadChainSettings()
                }
                Text("Choose the network you want to edit. Changes apply only to this network.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                Divider()
                Text("How Postkey checks transfers")
                    .font(.headline)
                Text("Postkey sends transactions through your primary provider and checks them with a second provider. Only use services you trust.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
        } detail: {
            PostkeyCard {
                Text(selectedChain.displayName)
                    .font(.headline)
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
            PostkeyCard {
                Label("Wallet protection", systemImage: "lock.shield")
                    .font(.headline)
                if let pocket = container.policyStore.pocketConfig {
                    detailRow("Wallet type", pocket.pocketMode.displayName)
                    detailRow("How keys are protected", pocket.pocketMode.hardwareGuaranteeSummary)
                }
                detailRow("Payments", "Confirm each payment with \(container.biometricRecovery.biometryDisplayName). Changing your enrolled biometrics locks the spending key until recovery.")
                detailRow("App requests", "This iPhone uses a separate key to receive and review requests. Wallet backups exclude device keys.")
                DisclosureGroup("Encryption details") {
                    VStack(alignment: .leading, spacing: 12) {
                        detailRow("Spending key", "Secure Enclave · biometryCurrentSet")
                        detailRow("Device keys", "AfterFirstUnlockThisDeviceOnly")
                        if container.policyStore.pocketConfig?.pocketMode == .standardEOA {
                            detailRow("Backup encryption", "Argon2id (m=64 MiB, t=3, p=4, parameters bound in AAD)")
                        }
                        detailRow("Message encryption", "X-Wing (ML-KEM-768 + X25519) HPKE · Encrypt-then-Sign")
                        detailRow("Device signatures", "LAMPS Composite (Ed25519 + ML-DSA-65)")
                    }.padding(.top, 10)
                }.font(.subheadline.weight(.medium))
            }
        } detail: {
            PostkeyCard {
                Label("This iPhone", systemImage: "iphone")
                    .font(.headline)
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
                    Text("This replaces the X-Wing encryption key for messages. Your spending key stays the same. Keep your iPhone online while the server updates.")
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
