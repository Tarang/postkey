import SwiftUI

/// Hash-Chained Authorization History + Signed Worker Head Sync + Argon2id Offline Recovery Kit Screen.
public struct HistoryRecoveryView: View {
    @Bindable public var viewModel: HistoryRecoveryViewModel

    public var body: some View {
        NavigationStack {
            List {
                if let status = viewModel.statusMessage {
                    Section {
                        Text(status)
                            .font(.footnote)
                            .foregroundStyle(.green)
                    }
                }
                if let err = viewModel.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                // MARK: Hash-Chained Log Integrity
                Section("Authorization Log Integrity") {
                    HStack {
                        Label(
                            viewModel.isLocalHashChainValid ? "Local SHA-256 Chain Verified" : "CHAIN INTEGRITY ERROR",
                            systemImage: viewModel.isLocalHashChainValid ? "checkmark.seal.fill" : "xmark.octagon.fill"
                        )
                        .foregroundStyle(viewModel.isLocalHashChainValid ? .green : .red)
                        Spacer()
                        Text("\(viewModel.localLogEntries.count) events")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    if let head = viewModel.workerHeadStatus {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Worker Signed Head #\(head.lastSyncedSeq) (\(head.workerSignatureVerified ? "Verified" : "INVALID"))")
                                .font(.caption.bold())
                                .foregroundStyle(head.workerSignatureVerified ? .green : .red)
                            Text("Hash: \(head.lastSyncedEventHash.prefix(24))…")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack {
                        Button("Sync Worker Head") {
                            Task { await viewModel.syncWorkerAuditLog() }
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.isBusy)

                        Spacer()

                        Button("Export JSON Receipts") {
                            viewModel.exportReceipts()
                        }
                        .buttonStyle(.bordered)
                    }

                    if let receipts = viewModel.exportedReceiptsJson {
                        Button("Copy Exported Receipts JSON (Local-Only, 2m)") {
                            UIPasteboard.general.setItems(
                                [[UIPasteboard.typeAutomatic: receipts]],
                                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)]
                            )
                        }
                        .font(.caption)
                    }
                }

                // MARK: Recovery Kit Export & Offline Restore
                Section("Recovery Kit (Argon2id · Offline Capable)") {
                    if let pocket = viewModel.pocketConfig, pocket.pocketMode == .smartAccountP256 {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Smart Pocket (Option A) Hardware Recovery")
                                .font(.subheadline.bold())
                            Text("Your Secure Enclave P-256 key is non-extractable by design. Use your offline Ledger Stax backup recovery owner (\(pocket.ledgerBackupOwnerAddress ?? "not set")) to rotate device owners or sweep funds on-chain if this phone is lost or Face ID is reset.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        SecureField("New Argon2id Export Passphrase (12+ chars)", text: $viewModel.exportPassphrase)
                        Button("Export Argon2id Recovery Kit (Requires Face ID)") {
                            viewModel.exportStandardRecoveryKit()
                        }
                        if let kit = viewModel.exportedRecoveryKitJson {
                            Text(kit)
                                .font(.system(.caption2, design: .monospaced))
                                .lineLimit(5)
                            Button("Copy Recovery Kit JSON (Local-Only, 2m)") {
                                UIPasteboard.general.setItems(
                                    [[UIPasteboard.typeAutomatic: kit]],
                                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)]
                                )
                            }
                            .buttonStyle(.bordered)
                        }
                    }

                    DisclosureGroup("Independent Offline Restore (Works Without Worker)") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Paste a `postkey-recovery/v1` Argon2id Recovery Kit JSON to restore your Standard Pocket offline and bind to fresh `biometryCurrentSet` Face ID:")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextEditor(text: $viewModel.offlineRestoreKitInput)
                                .font(.system(.caption2, design: .monospaced))
                                .frame(height: 110)
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.3)))
                            SecureField("Recovery Passphrase", text: $viewModel.offlineRestorePassphrase)
                                .textFieldStyle(.roundedBorder)
                            Button("Restore Offline Now") {
                                viewModel.performOfflineRestore()
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }

                // MARK: Local Hash-Chained Entries
                Section("Recent Local Events") {
                    if viewModel.localLogEntries.isEmpty {
                        Text("No authorization events recorded yet.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.localLogEntries.prefix(30)) { entry in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("#\(entry.seq) · \(entry.eventType)")
                                        .font(.caption.bold())
                                    Spacer()
                                    Text(entry.timestamp, style: .time)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Text(entry.summary)
                                    .font(.caption)
                                Text("Hash: \(entry.entryHashHex.prefix(20))…")
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("History & Recovery")
        }
    }
}
