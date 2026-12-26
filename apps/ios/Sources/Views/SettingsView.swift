import SwiftUI

/// Tab 4: Settings — Clean, jargon-free main Settings with dedicated pushed subpages
/// (`NetworkSettingsView`, `SecurityDetailsView`, `PairingScannerView`, `AddressBookView`, `PanicFreezeView`)
/// using native iOS Back navigation (ZERO nested `NavigationStack`s!).
public struct SettingsView: View {
    public let container: AppContainer
    public var freezeVM: PanicFreezeViewModel?

    @State private var notificationStatus: String?

    public init(container: AppContainer, freezeVM: PanicFreezeViewModel? = nil) {
        self.container = container
        self.freezeVM = freezeVM
    }

    public var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 18) {
                if let status = notificationStatus {
                    PostkeyBanner(.success, title: status)
                }

                // 1. Wallet Section
                PostkeyCard(padding: 0) {
                    VStack(spacing: 0) {
                        if let pocket = container.policyStore.pocketConfig {
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(pocket.pocketMode == .standardEOA ? "Standard Wallet" : "Smart Wallet")
                                        .font(.headline)
                                        .foregroundStyle(PostkeyTheme.textPrimary)
                                    PostkeyAddressPill(pocket.pocketAddress)
                                }
                                Spacer()
                                PostkeyStatusBadge(
                                    pocket.isBackupVerified ? "Backed Up" : "Unverified",
                                    color: pocket.isBackupVerified ? PostkeyTheme.emerald : PostkeyTheme.amber
                                )
                            }
                            .padding(16)
                            Divider().overlay(PostkeyTheme.border)
                        }

                        settingsNavRow(icon: "qrcode", color: PostkeyTheme.cyan, title: "Receive Address & QR") {
                            ReceiveView(container: container)
                        }
                        Divider().overlay(PostkeyTheme.border)

                        settingsNavRow(icon: "person.crop.rectangle.stack", color: PostkeyTheme.accent, title: "Trusted Contacts & Vault") {
                            AddressBookView(container: container)
                        }
                        Divider().overlay(PostkeyTheme.border)

                        settingsNavRow(
                            icon: "snowflake",
                            color: container.policyStore.isLocallyFrozen ? PostkeyTheme.coral : PostkeyTheme.cyan,
                            title: container.policyStore.isLocallyFrozen ? "Wallet Frozen (Manage)" : "Freeze Wallet"
                        ) {
                            PanicFreezeView(viewModel: freezeVM ?? PanicFreezeViewModel(container: container))
                        }
                    }
                }

                // 2. Server & Alerts Section
                PostkeyCard(padding: 0) {
                    VStack(spacing: 0) {
                        settingsNavRow(
                            icon: "qrcode.viewfinder",
                            color: PostkeyTheme.emerald,
                            title: container.policyStore.pairedWorker == nil ? "Connect Your Server" : "Connected Server",
                            detail: container.policyStore.pairedWorker?.workerURL.host ?? "Not paired"
                        ) {
                            PairingScannerView(viewModel: PairingViewModel(container: container))
                        }

                        Divider().overlay(PostkeyTheme.border)

                        Button {
                            Task {
                                await container.pushManager.requestPermissionAndRegister()
                                if let worker = container.policyStore.pairedWorker,
                                   let handle = try? container.loadOrInitializeDeviceIdentity() {
                                    await container.pushManager.uploadTokenIfNeeded(
                                        workerClient: container.workerClient,
                                        worker: worker,
                                        deviceHandle: handle
                                    )
                                }
                                notificationStatus = "Push alert preference updated."
                            }
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "bell.badge.fill")
                                    .foregroundStyle(PostkeyTheme.amber)
                                    .frame(width: 24)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Enable Instant Approval Alerts")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(PostkeyTheme.textPrimary)
                                    Text("Generic alerts only — no amounts or addresses ever sent in pushes.")
                                        .font(.caption2)
                                        .foregroundStyle(PostkeyTheme.textSecondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption)
                                    .foregroundStyle(PostkeyTheme.textMuted)
                            }
                            .padding(16)
                        }
                        .buttonStyle(.plain)
                    }
                }

                // 3. Advanced & Technical Security Details
                PostkeyCard(padding: 0) {
                    VStack(spacing: 0) {
                        settingsNavRow(icon: "network", color: PostkeyTheme.cyan, title: "Networks, RPCs & SwapGuard") {
                            NetworkSettingsView(container: container)
                        }
                        Divider().overlay(PostkeyTheme.border)
                        settingsNavRow(icon: "lock.shield.fill", color: PostkeyTheme.accent, title: "Security Details") {
                            SecurityDetailsView(container: container)
                        }
                    }
                }
            }
            .navigationTitle("Settings")
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
        }
    }

    private func settingsNavRow<Destination: View>(
        icon: String,
        color: Color,
        title: String,
        detail: String? = nil,
        @ViewBuilder destination: () -> Destination
    ) -> some View {
        NavigationLink(destination: destination) {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .foregroundStyle(color)
                    .frame(width: 24)
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                if let detail {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                        .lineLimit(1)
                }
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textMuted)
            }
            .padding(16)
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Pushed Subpage: Per-Chain RPCs & Pinned SwapGuard (NO Nested NavigationStack!)

public struct NetworkSettingsView: View {
    public let container: AppContainer

    @State private var selectedChainId: UInt64 = SupportedChain.baseSepolia.chainId
    @State private var primaryRpcInput: String = ""
    @State private var secondaryRpcInput: String = ""
    @State private var swapGuardInput: String = ""
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    private var selectedChain: SupportedChain {
        SupportedChain.byChainId(selectedChainId) ?? .baseSepolia
    }

    public var body: some View {
        AdaptivePageContainer(spacing: 16) {
            if let status = statusMessage {
                PostkeyBanner(.success, title: status)
            }
            if let err = errorMessage {
                PostkeyBanner(.error, title: err)
            }

            PostkeyCard {
                Text("Select Blockchain Network")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)

                Picker("Network", selection: $selectedChainId) {
                    ForEach(SupportedChain.allSupported) { chain in
                        Text("\(chain.displayName) (\(chain.chainId))").tag(chain.chainId)
                    }
                }
                .pickerStyle(.menu)
                .tint(PostkeyTheme.cyan)
                .onChange(of: selectedChainId) { _, _ in
                    loadChainSettings()
                }

                PostkeyInputBox("Primary Broadcast RPC (https://…)") {
                    TextField("https://…", text: $primaryRpcInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                PostkeyInputBox("Independent Secondary Check RPC (https://…)") {
                    TextField("https://…", text: $secondaryRpcInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                PostkeyInputBox("Pinned SwapGuard Contract (0x…, optional)") {
                    TextField("0x… (for self-hosted swaps)", text: $swapGuardInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                Text("For self-hosted deployments, pin your deployed SwapGuard contract address per network so Postkey strictly enforces it on every swap.")
                    .font(.caption2)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                PostkeyPrimaryButton("Save Network Settings", icon: "checkmark.circle.fill") {
                    saveCustomRpcsAndSwapGuard()
                }
            }
        }
        .navigationTitle("Networks & RPCs")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
        .onAppear { loadChainSettings() }
    }

    private func loadChainSettings() {
        let prefs = container.policyStore.state.rpcPreferences
        let chain = selectedChain
        primaryRpcInput = prefs.primaryRpc(for: chain).absoluteString
        secondaryRpcInput = prefs.secondaryRpc(for: chain).absoluteString
        swapGuardInput = prefs.swapGuardAddress(for: chain.chainId) ?? ""
    }

    private func saveCustomRpcsAndSwapGuard() {
        errorMessage = nil
        statusMessage = nil
        guard let primary = URL(string: primaryRpcInput), primary.scheme?.lowercased() == "https",
              let secondary = URL(string: secondaryRpcInput), secondary.scheme?.lowercased() == "https" else {
            errorMessage = "RPC endpoints must be valid HTTPS URLs."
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
                errorMessage = "Invalid SwapGuard address — must be a valid non-zero EVM contract address (not EntryPoint)."
                return
            }
            prefs.swapGuardByChain[chain.chainId] = checksummed
            swapGuardInput = checksummed
        }
        prefs.customPrimaryRpcByChain[chain.chainId] = primary
        prefs.customSecondaryRpcByChain[chain.chainId] = secondary
        container.policyStore.updateRpcPreferences(prefs)
        statusMessage = "Saved \(chain.displayName) RPC & pinned SwapGuard settings."
    }
}

// MARK: - Pushed Subpage: Technical Cryptographic & Hardware Security Details (NO Nested NavigationStack!)

public struct SecurityDetailsView: View {
    public let container: AppContainer
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    public var body: some View {
        AdaptivePageContainer(spacing: 16) {
            if let status = statusMessage {
                PostkeyBanner(.success, title: status)
            }
            if let err = errorMessage {
                PostkeyBanner(.error, title: err)
            }

            PostkeyCard {
                Text("Hardware Key Separation")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)

                if let pocket = container.policyStore.pocketConfig {
                    detailRow("Pocket Mode", pocket.pocketMode.displayName)
                    detailRow("Architecture", pocket.pocketMode.hardwareGuaranteeSummary)
                }
                detailRow("Spending Key Gate", "Secure Enclave · biometryCurrentSet (per-operation Face ID)")
                detailRow("Device Auth / KEM Gate", "AfterFirstUnlockThisDeviceOnly (never backed up)")
                detailRow("Offline Backup KDF", "Argon2id (m=64 MiB, t=3, p=4, params bound in AAD)")
                detailRow("Transport Encryption", "X-Wing (ML-KEM-768 + X25519) HPKE · Encrypt-then-Sign")
                detailRow("Device Auth Signatures", "LAMPS Composite (Ed25519 + ML-DSA-65)")
            }

            PostkeyCard {
                Text("Device Transport Identity")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)

                if let handle = container.cachedDeviceHandle {
                    detailRow("Device ID", handle.deviceId)
                    detailRow("device-kem Version", "v\(handle.kemKeyVersion)")
                }
                if let worker = container.policyStore.pairedWorker {
                    detailRow("Worker ID", worker.workerId)
                    detailRow("Worker Fingerprint", worker.workerPubFingerprint)
                }
                detailRow("APNs Environment", container.pushManager.isSandboxEnvironment ? "Sandbox (Debug)" : "Production (Release)")
                detailRow("APNs Token", container.pushManager.currentApnsTokenHex.map { "\($0.prefix(12))…" } ?? "Not registered")
                detailRow("Notification Service Extension", "Disabled (zero sensitive push payloads)")

                PostkeySecondaryButton("Rotate X-Wing device-kem Key", icon: "arrow.triangle.2.circlepath", foreground: PostkeyTheme.cyan) {
                    Task { await rotateKem() }
                }
            }
        }
        .navigationTitle("Security Details")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(PostkeyTheme.textSecondary)
            Text(value)
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(PostkeyTheme.textPrimary)
                .textSelection(.enabled)
        }
    }

    private func rotateKem() async {
        errorMessage = nil
        statusMessage = nil
        do {
            try await container.rotateDeviceKem()
            statusMessage = "Rotated X-Wing device-kem keypair successfully (spending keys untouched)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
