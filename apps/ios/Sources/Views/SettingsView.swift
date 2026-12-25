import SwiftUI

/// Settings: Direct Phone Broadcast RPCs, Secondary RPC, Bundler, APNs status,
/// Device-KEM rotation, Worker Pairing, and Biometry status.
public struct SettingsView: View {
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
        NavigationStack {
            List {
                if let status = statusMessage {
                    Section { Text(status).font(.caption).foregroundStyle(.green) }
                }
                if let err = errorMessage {
                    Section { Text(err).font(.caption).foregroundStyle(.red) }
                }

                Section("Hardware Security & Key Separation") {
                    if let pocket = container.policyStore.pocketConfig {
                        LabeledContent("Pocket Mode", value: pocket.pocketMode.displayName)
                        LabeledContent("Pocket Address", value: "\(pocket.pocketAddress.prefix(10))…\(pocket.pocketAddress.suffix(6))")
                        LabeledContent("Backup Verified", value: pocket.isBackupVerified ? "Yes" : "Pending")
                    }
                    LabeledContent("Spending Key Policy", value: "biometryCurrentSet (Strict)")
                    LabeledContent("Device Keys Policy", value: "AfterFirstUnlockThisDeviceOnly")
                    if let handle = container.cachedDeviceHandle {
                        LabeledContent("Device ID", value: handle.deviceId)
                        LabeledContent("device-kem Version", value: "v\(handle.kemKeyVersion)")
                    }
                    Button("Rotate X-Wing device-kem Key (Forward Secrecy)") {
                        Task { await rotateKem() }
                    }
                }

                Section("APNs Push Notifications (Optional Accelerator)") {
                    LabeledContent("Environment", value: container.pushManager.isSandboxEnvironment ? "Sandbox (Debug)" : "Production (Release)")
                    LabeledContent("APNs Token", value: container.pushManager.currentApnsTokenHex.map { "\($0.prefix(12))…" } ?? "Not registered")
                    Text("Push notifications carry ONLY generic alert text (zero tx fields, zero NSE, zero notification-level Approve action). Inbox works 100% independently via pull/WS.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Button("Enable Visible Time-Sensitive APNs Alerts") {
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
                        }
                    }
                }

                Section("Self-Hosted Cloudflare Worker") {
                    if let worker = container.policyStore.pairedWorker {
                        LabeledContent("Origin", value: worker.workerURL.absoluteString)
                        LabeledContent("Worker ID", value: worker.workerId)
                        LabeledContent("Fingerprint", value: worker.workerPubFingerprint)
                    } else {
                        Text("Not paired yet.")
                            .foregroundStyle(.secondary)
                    }
                    NavigationLink("Scan Pairing QR Code") {
                        PairingScannerView(viewModel: PairingViewModel(container: container))
                    }
                }

                Section("Direct Phone Broadcast RPC & Pinned SwapGuard") {
                    Picker("Chain", selection: $selectedChainId) {
                        ForEach(SupportedChain.allSupported) { chain in
                            Text("\(chain.displayName) (\(chain.chainId))").tag(chain.chainId)
                        }
                    }
                    .onChange(of: selectedChainId) { _, _ in
                        loadChainSettings()
                    }
                    TextField("Primary EVM RPC URL (https://…)", text: $primaryRpcInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Independent Secondary RPC URL (https://…)", text: $secondaryRpcInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Pinned SwapGuard Address (0x…, optional)", text: $swapGuardInput)
                        .font(.system(.caption, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Text("For self-hosted deployments, pin your deployed SwapGuard contract address per chain so PostkeyCore strictly enforces it on every swap.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Button("Save Chain RPC & SwapGuard") {
                        saveCustomRpcsAndSwapGuard()
                    }
                }

                Section("Local Address Book & External Vault") {
                    NavigationLink("Manage Address Book & External Vault") {
                        AddressBookView(container: container)
                    }
                }
            }
            .navigationTitle("Settings")
            .onAppear {
                loadChainSettings()
            }
        }
    }

    private func loadChainSettings() {
        let prefs = container.policyStore.state.rpcPreferences
        let chain = selectedChain
        primaryRpcInput = prefs.primaryRpc(for: chain).absoluteString
        secondaryRpcInput = prefs.secondaryRpc(for: chain).absoluteString
        swapGuardInput = prefs.swapGuardAddress(for: chain.chainId) ?? ""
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
        statusMessage = "Updated \(chain.displayName) RPC & pinned SwapGuard settings."
    }
}
