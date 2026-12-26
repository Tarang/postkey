import SwiftUI
import UniformTypeIdentifiers

/// Tab 3: Activity & Wallet Backup.
/// Clean dark timeline of wallet events, native `.fileExporter`/`.fileImporter` backup & restore,
/// and collapsible hash-chain audit integrity tools.
public struct HistoryRecoveryView: View {
    @Bindable public var viewModel: HistoryRecoveryViewModel

    @State private var showExportSheet: Bool = false
    @State private var showRestoreSheet: Bool = false
    @State private var showBackupExporter: Bool = false
    @State private var showAdvancedIntegrity: Bool = false
    @State private var copiedReceipts: Bool = false

    public var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 18) {
                if let status = viewModel.statusMessage {
                    PostkeyBanner(.success, title: status)
                }
                if let err = viewModel.errorMessage {
                    PostkeyBanner(.error, title: err)
                }

                // 1. Recent Activity Timeline
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Recent Activity")
                            .font(.headline)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                        Spacer()
                        PostkeyStatusBadge(
                            viewModel.isLocalHashChainValid ? "Verified" : "Check Log",
                            color: viewModel.isLocalHashChainValid ? PostkeyTheme.emerald : PostkeyTheme.coral
                        )
                    }

                    if viewModel.localLogEntries.isEmpty {
                        PostkeyCard {
                            Text("No wallet activity yet. Approvals, rejections, and agent connections will show up here.")
                                .font(.subheadline)
                                .foregroundStyle(PostkeyTheme.textSecondary)
                        }
                    } else {
                        PostkeyCard(padding: 12) {
                            ForEach(Array(viewModel.localLogEntries.prefix(30).enumerated()), id: \.element.id) { idx, entry in
                                if idx > 0 {
                                    Divider().overlay(PostkeyTheme.border)
                                }
                                activityRow(entry)
                            }
                        }
                    }
                }

                // 2. Wallet Backup & Restore Card (Jargon-free!)
                backupCard

                // 3. Collapsed Audit Log Verification (Power Users / Auditors)
                PostkeyCard {
                    DisclosureGroup("Audit Log Integrity & Receipts", isExpanded: $showAdvancedIntegrity) {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                Label(
                                    viewModel.isLocalHashChainValid ? "Local SHA-256 chain valid" : "Chain integrity error",
                                    systemImage: viewModel.isLocalHashChainValid ? "checkmark.seal.fill" : "xmark.octagon.fill"
                                )
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(viewModel.isLocalHashChainValid ? PostkeyTheme.emerald : PostkeyTheme.coral)
                                Spacer()
                                Text("\(viewModel.localLogEntries.count) events")
                                    .font(.caption2)
                                    .foregroundStyle(PostkeyTheme.textSecondary)
                            }

                            if let head = viewModel.workerHeadStatus {
                                Text("Server signed head #\(head.lastSyncedSeq) (\(head.workerSignatureVerified ? "Verified" : "INVALID"))")
                                    .font(.caption2)
                                    .foregroundStyle(head.workerSignatureVerified ? PostkeyTheme.emerald : PostkeyTheme.coral)
                            }

                            HStack(spacing: 10) {
                                PostkeySecondaryButton("Sync Server Log", icon: "arrow.triangle.2.circlepath") {
                                    Task { await viewModel.syncWorkerAuditLog() }
                                }
                                .disabled(viewModel.isBusy)

                                PostkeySecondaryButton("Prepare Receipts", icon: "doc.text") {
                                    viewModel.exportReceipts()
                                }
                            }

                            if let receipts = viewModel.exportedReceiptsJson {
                                PostkeySecondaryButton(
                                    copiedReceipts ? "Receipts Copied (2m)" : "Copy Receipts (Local Only, 2m)",
                                    icon: copiedReceipts ? "checkmark" : "doc.on.doc",
                                    foreground: PostkeyTheme.cyan
                                ) {
                                    SensitivePasteboard.copy(receipts, ttlSeconds: 120)
                                    copiedReceipts = true
                                }
                            }
                        }
                        .padding(.top, 10)
                    }
                    .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            .navigationTitle("Activity")
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .refreshable {
                await viewModel.syncWorkerAuditLog()
            }
            .sheet(isPresented: $showExportSheet, onDismiss: {
                viewModel.clearExportedRecoveryKit()
            }) {
                exportBackupSheet
            }
            .sheet(isPresented: $showRestoreSheet) {
                restoreBackupSheet
            }
        }
    }

    private var backupCard: some View {
        PostkeyCard {
            Label("Wallet Backup & Recovery", systemImage: "externaldrive.badge.checkmark")
                .font(.headline)
                .foregroundStyle(PostkeyTheme.textPrimary)

            if let pocket = viewModel.pocketConfig, pocket.pocketMode == .smartAccountP256 {
                Text("Your Smart Wallet is locked to this iPhone's security chip. If you lose this phone, recover funds directly from your Ledger backup wallet (\(pocket.ledgerBackupOwnerAddress ?? "configured")).")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            } else {
                Text("Save a fresh encrypted backup file anytime, or restore a wallet completely offline.")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                HStack(spacing: 10) {
                    PostkeySecondaryButton("Export Backup", icon: "square.and.arrow.up", foreground: PostkeyTheme.cyan) {
                        viewModel.errorMessage = nil
                        showExportSheet = true
                    }
                    PostkeySecondaryButton("Restore Offline", icon: "arrow.counterclockwise") {
                        viewModel.errorMessage = nil
                        showRestoreSheet = true
                    }
                }
            }
        }
    }

    private func activityRow(_ entry: AuthorizationLogEntry) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: iconForEvent(entry.eventType))
                .font(.subheadline)
                .foregroundStyle(colorForEvent(entry.eventType))
                .frame(width: 24, height: 24)
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text(humanEventTitle(entry.eventType))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Spacer()
                    Text(entry.timestamp, style: .time)
                        .font(.caption2)
                        .foregroundStyle(PostkeyTheme.textMuted)
                }
                Text(entry.summary)
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
        .padding(.vertical, 4)
    }

    private var exportBackupSheet: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 16) {
                Text("Create Encrypted Backup File")
                    .font(.title3.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Choose a backup password (12+ characters) and unlock with Face ID to save a new `Postkey-Backup.postkey` file.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                PostkeyCard {
                    PostkeyInputBox("New Backup Password (12+ chars)") {
                        SecureField("Enter password", text: $viewModel.exportPassphrase)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }

                    if viewModel.exportedRecoveryKitJson != nil {
                        PostkeyPrimaryButton("Save Backup File", icon: "square.and.arrow.down.fill", tint: PostkeyTheme.emerald) {
                            showBackupExporter = true
                        }
                        PostkeySecondaryButton("Copy Backup Text (Local Only, 2m)", icon: "doc.on.doc", foreground: PostkeyTheme.cyan) {
                            if let kit = viewModel.exportedRecoveryKitJson {
                                SensitivePasteboard.copy(kit, ttlSeconds: 120)
                                viewModel.statusMessage = "Copied backup text locally (auto-clears in 2 min)."
                            }
                        }
                    } else {
                        PostkeyPrimaryButton("Unlock with Face ID & Create Backup", icon: "faceid", isLoading: viewModel.isBusy) {
                            Task {
                                await viewModel.exportStandardRecoveryKit()
                                if viewModel.exportedRecoveryKitJson != nil {
                                    showBackupExporter = true
                                }
                            }
                        }
                        .disabled(viewModel.isBusy)
                    }
                }

                if let err = viewModel.errorMessage {
                    PostkeyBanner(.error, title: err)
                }
            }
            .navigationTitle("Export Backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        viewModel.clearExportedRecoveryKit()
                        showExportSheet = false
                    }
                    .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
            .fileExporter(
                isPresented: $showBackupExporter,
                document: PostkeyBackupDocument(content: viewModel.exportedRecoveryKitJson ?? ""),
                contentType: .data,
                defaultFilename: "Postkey-Backup.postkey"
            ) { result in
                switch result {
                case .success:
                    viewModel.statusMessage = "Saved encrypted backup file (Postkey-Backup.postkey)."
                    viewModel.errorMessage = nil
                    viewModel.clearExportedRecoveryKit()
                    showExportSheet = false
                case .failure(let error):
                    viewModel.errorMessage = "Could not save backup file: \(error.localizedDescription)"
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private var restoreBackupSheet: some View {
        OfflineActivityRestoreSheet(viewModel: viewModel)
    }

    private func humanEventTitle(_ type: String) -> String {
        switch type {
        case "APPROVAL_SIGNED_AND_BROADCAST": return "Approved & Sent"
        case "APPROVAL_REJECTED": return "Rejected Request"
        case "APPROVAL_SUBMISSION_UNKNOWN": return "Broadcast Pending Check"
        case "LOCAL_PANIC_FREEZE_ACTIVATED": return "Wallet Frozen"
        case "PANIC_FREEZE_LIFTED": return "Wallet Unfrozen"
        case "WORKER_PAIRED": return "Server Connected"
        case "BEARER_TOKEN_MINTED": return "AI Agent Connected"
        case "BEARER_TOKEN_REVOKED": return "AI Agent Disconnected"
        case "AGENT_MUTED": return "Agent Muted"
        case "AGENT_UNMUTED": return "Agent Unmuted"
        case "BACKUP_VERIFIED": return "Backup Verified"
        case "RECOVERY_KIT_EXPORTED": return "Backup Exported"
        case "STANDARD_POCKET_CREATED": return "Standard Wallet Created"
        case "SMART_POCKET_CREATED": return "Smart Wallet Created"
        case "OFFLINE_RECOVERY_RESTORED": return "Wallet Restored"
        case "ADDRESS_BOOK_ADDED": return "Contact Saved"
        default: return type.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    private func iconForEvent(_ type: String) -> String {
        if type.contains("FREEZE") { return "snowflake" }
        if type.contains("REJECTED") || type.contains("REVOKED") { return "xmark.circle.fill" }
        if type.contains("SIGNED") || type.contains("VERIFIED") { return "checkmark.circle.fill" }
        if type.contains("TOKEN") || type.contains("OAUTH") { return "sparkles" }
        if type.contains("PAIRED") { return "link.circle.fill" }
        return "clock.fill"
    }

    private func colorForEvent(_ type: String) -> Color {
        if type.contains("FREEZE") || type.contains("REJECTED") || type.contains("REVOKED") { return PostkeyTheme.coral }
        if type.contains("SIGNED") || type.contains("VERIFIED") || type.contains("PAIRED") { return PostkeyTheme.emerald }
        return PostkeyTheme.cyan
    }
}

private struct OfflineActivityRestoreSheet: View {
    @Bindable var viewModel: HistoryRecoveryViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var showFileImporter: Bool = false
    @State private var showPasteAdvanced: Bool = false

    var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 16) {
                Text("Restore Wallet Offline")
                    .font(.title3.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Choose your `Postkey-Backup.postkey` file and enter your backup password. Works with zero internet.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                PostkeyCard {
                    PostkeySecondaryButton(
                        viewModel.offlineRestoreFileName.map { "Selected: \($0)" } ?? "Choose Backup File",
                        icon: viewModel.offlineRestoreFileName != nil ? "checkmark.doc.fill" : "folder.fill",
                        foreground: viewModel.offlineRestoreFileName != nil ? PostkeyTheme.emerald : PostkeyTheme.cyan
                    ) {
                        showFileImporter = true
                    }

                    DisclosureGroup("Advanced: Paste backup text", isExpanded: $showPasteAdvanced) {
                        TextEditor(text: $viewModel.offlineRestoreKitInput)
                            .font(.system(.caption2, design: .monospaced))
                            .scrollContentBackground(.hidden)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                            .frame(height: 100)
                            .padding(8)
                            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 10))
                            .padding(.top, 6)
                    }
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                    PostkeyInputBox("Backup Password") {
                        SecureField("Enter password", text: $viewModel.offlineRestorePassphrase)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }
                }

                if let err = viewModel.errorMessage {
                    PostkeyBanner(.error, title: err)
                }
            } footer: {
                StickyActionBar {
                    PostkeyPrimaryButton("Restore & Bind to Face ID", icon: "faceid", isLoading: viewModel.isBusy) {
                        Task {
                            await viewModel.performOfflineRestore()
                            if viewModel.errorMessage == nil {
                                dismiss()
                            }
                        }
                    }
                    .disabled(viewModel.isBusy)
                }
            }
            .navigationTitle("Restore Offline")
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
                        viewModel.loadOfflineRestoreFile(url: url)
                    }
                case .failure(let error):
                    viewModel.errorMessage = "Could not open backup file: \(error.localizedDescription)"
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
