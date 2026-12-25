import SwiftUI

/// Onboarding screen supporting BOTH Pocket modes:
/// - Standard Pocket (Option B): EOA + mandatory verified Argon2id Recovery Kit check BEFORE funding!
/// - Smart Pocket (Option A): Hardware-isolated Secure Enclave P-256 + Ledger Stax backup recovery owner!
public struct OnboardingView: View {
    @Bindable public var viewModel: OnboardingViewModel
    @State private var showOfflineRestoreSheet: Bool = false

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Create Your Agent Pocket")
                            .font(.largeTitle.bold())
                        Text("Postkey holds ONLY a separately funded Agent Pocket. Keep your main vault completely outside Postkey (e.g., on your Ledger Stax).")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if viewModel.isStandardPocketPendingVerification {
                        mandatoryBackupVerificationCard
                    } else {
                        modePickerSection
                        if viewModel.selectedMode == .standardEOA {
                            standardPocketSetupCard
                        } else {
                            smartPocketSetupCard
                        }
                    }

                    if let status = viewModel.statusMessage {
                        Text(status)
                            .font(.footnote)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.green.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                    }

                    if let err = viewModel.errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                    }

                    Button("Restore Existing Standard Pocket Offline…") {
                        showOfflineRestoreSheet = true
                    }
                    .font(.footnote)
                    .frame(maxWidth: .infinity)
                }
                .padding()
            }
            .navigationTitle("Postkey Setup")
            .sheet(isPresented: $showOfflineRestoreSheet) {
                offlineRestoreSheet
            }
        }
    }

    private var modePickerSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("Pocket Mode", selection: $viewModel.selectedMode) {
                ForEach(PocketMode.allCases) { mode in
                    Text(mode == .standardEOA ? "Standard Pocket" : "Smart Pocket").tag(mode)
                }
            }
            .pickerStyle(.segmented)

            Text(viewModel.selectedMode.hardwareGuaranteeSummary)
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private var standardPocketSetupCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Option B · Standard Pocket (EOA)")
                .font(.headline)
            Text("Protected by Secure Enclave ECIES (`biometryCurrentSet`) wrapping your vault inside PostkeyCore. You MUST export and verify your Argon2id Recovery Kit before funding.")
                .font(.caption)
                .foregroundStyle(.secondary)

            SecureField("Recovery Kit Passphrase (12+ chars)", text: $viewModel.recoveryPassphrase)
                .textFieldStyle(.roundedBorder)
            SecureField("Confirm Passphrase", text: $viewModel.confirmPassphrase)
                .textFieldStyle(.roundedBorder)

            Button {
                viewModel.createStandardPocket()
            } label: {
                Text("Generate Standard Pocket & Recovery Kit")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isBusy)
        }
        .padding()
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var mandatoryBackupVerificationCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Mandatory Pre-Funding Backup Verification", systemImage: "checkmark.seal")
                .font(.headline)
                .foregroundStyle(.orange)

            Text("Save the Argon2id Recovery Kit below offline (password manager / encrypted USB). Receive & Deposit QR stays LOCKED until you pass the restore test.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let kit = viewModel.generatedRecoveryKitJson {
                ScrollView {
                    Text(kit)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 150)
                .padding(8)
                .background(Color(.systemBackground), in: RoundedRectangle(cornerRadius: 8))

                Button("Copy Argon2id Recovery Kit JSON (Local-Only, 2m)") {
                    UIPasteboard.general.setItems(
                        [[UIPasteboard.typeAutomatic: kit]],
                        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)]
                    )
                }
                .buttonStyle(.bordered)
            }

            if let prompt = viewModel.verificationPrompt {
                Text(prompt)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            SecureField("Re-enter passphrase to verify offline restore", text: $viewModel.verificationReentryPassphrase)
                .textFieldStyle(.roundedBorder)

            Button {
                viewModel.verifyBackupBeforeFunding()
            } label: {
                Text("Verify Offline Restore & Unlock Pocket")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 14))
    }

    private var smartPocketSetupCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Option A · Smart Pocket (Secure Enclave P-256)")
                .font(.headline)
            Text("Generates a non-extractable P-256 key directly inside Apple Secure Enclave (`biometryCurrentSet`) and pairs it with your offline Ledger Stax as backup recovery owner.")
                .font(.caption)
                .foregroundStyle(.secondary)

            TextField("Ledger Stax Backup Owner Address (0x…)", text: $viewModel.ledgerBackupOwnerAddress)
                .font(.system(.callout, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)

            TextField("PostkeyAccountFactory Address (0x…)", text: $viewModel.smartAccountFactoryAddress)
                .font(.system(.caption, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)

            Button {
                viewModel.createSmartPocket()
            } label: {
                Text("Create Hardware Secure Enclave Smart Pocket")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isBusy)
        }
        .padding()
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var offlineRestoreSheet: some View {
        NavigationStack {
            Form {
                Section("Argon2id Recovery Kit JSON (postkey-recovery/v1)") {
                    TextEditor(text: $viewModel.restoreKitJson)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 160)
                }
                Section("Recovery Passphrase") {
                    SecureField("Passphrase", text: $viewModel.restorePassphrase)
                }
                Section {
                    Button("Restore Offline & Bind to Face ID") {
                        viewModel.restoreOfflineFromKit()
                        if viewModel.errorMessage == nil {
                            showOfflineRestoreSheet = false
                        }
                    }
                }
            }
            .navigationTitle("Offline Restore")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showOfflineRestoreSheet = false }
                }
            }
        }
    }
}
