import SwiftUI
import UniformTypeIdentifiers

public struct HistoryRecoveryView: View {
    @Bindable public var viewModel: HistoryRecoveryViewModel

    @State private var filter: ActivityFilter = .all
    @State private var eventLimit = 20
    @State private var copiedReceipts = false
    @State private var selection: AuthorizationLogEntry?

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                if let status = viewModel.statusMessage { PostkeyBanner(.success, title: status) }
                if let error = viewModel.errorMessage { PostkeyBanner(.error, title: error) }
                if !viewModel.isLocalHashChainValid {
                    PostkeyBanner(.error, title: "Activity check failed", message: "The record on this iPhone appears incomplete or changed.")
                }

                Picker("Activity type", selection: $filter) {
                    ForEach(ActivityFilter.allCases, id: \.self) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: filter) { _, _ in eventLimit = 20 }
                timeline
            } detail: {
                verificationCard
            }
            .navigationTitle("Activity")
            .refreshable {
                if viewModel.isPaired && !viewModel.isBusy {
                    await viewModel.syncWorkerAuditLog()
                }
            }
            .sheet(item: $selection) { entry in
                ActivityReceipt(entry: entry)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
        }
    }

    @ViewBuilder private var timeline: some View {
        let events = viewModel.localLogEntries.filter(filter.includes)
        if events.isEmpty {
            VStack(spacing: 12) {
                Image(systemName: filter.symbol)
                    .font(.largeTitle)
                    .foregroundStyle(PostkeyTheme.accent)
                    .accessibilityHidden(true)
                Text(filter.emptyTitle).font(.headline)
                Text(filter.message)
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                    .multilineTextAlignment(.center)
            }
            .padding(24).frame(maxWidth: .infinity)
        } else {
            let days = Dictionary(grouping: events.prefix(eventLimit)) {
                Calendar.current.startOfDay(for: $0.timestamp)
            }
            ForEach(days.keys.sorted(by: >), id: \.self) { day in
                VStack(alignment: .leading, spacing: 10) {
                    Text(day, format: .dateTime.weekday(.wide).day().month().year())
                        .font(.subheadline.weight(.semibold)).foregroundStyle(PostkeyTheme.textSecondary)
                        .accessibilityAddTraits(.isHeader)
                    PostkeyCard(padding: 16) {
                        let entries = days[day] ?? []
                        ForEach(entries) { entry in
                            if entry.id != entries.first?.id { Divider() }
                            Button { selection = entry } label: {
                                ActivityRow(entry: entry)
                            }
                            .buttonStyle(PostkeyPressStyle())
                        }
                    }
                }
            }
            if events.count > eventLimit {
                PostkeySecondaryButton("Show earlier activity", icon: "chevron.down") { eventLimit += 20 }
            }
        }
    }

    private var verificationCard: some View {
        PostkeyCard {
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 16) {
                    Text("\(viewModel.localLogEntries.count) events on this iPhone")
                        .font(.subheadline)
                    if let head = viewModel.workerHeadStatus {
                        Text(head.workerSignatureVerified
                             ? "Verified online through event #\(head.lastSyncedSeq)"
                             : "Couldn’t verify online activity")
                            .font(.subheadline)
                            .foregroundStyle(head.workerSignatureVerified ? PostkeyTheme.emerald : PostkeyTheme.coral)
                    }
                    if viewModel.isPaired {
                        PostkeySecondaryButton(viewModel.isBusy ? "Checking…" : "Check online activity", icon: "arrow.triangle.2.circlepath") {
                            Task { await viewModel.syncWorkerAuditLog() }
                        }
                        .disabled(viewModel.isBusy)
                    }
                    Text("Receipts include your activity details. They stay on this iPhone’s clipboard for two minutes.")
                        .font(.footnote)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    PostkeySecondaryButton(
                        copiedReceipts ? "Receipts copied" : "Copy all receipts",
                        icon: copiedReceipts ? "checkmark" : "doc.on.doc"
                    ) {
                        viewModel.exportReceipts()
                        if let receipts = viewModel.exportedReceiptsJson {
                            SensitivePasteboard.copy(receipts)
                            viewModel.exportedReceiptsJson = nil
                            copiedReceipts = true
                        }
                    }
                    .task(id: copiedReceipts) {
                        guard copiedReceipts else { return }
                        do { try await Task.sleep(for: .seconds(2)) } catch { return }
                        copiedReceipts = false
                    }
                }
                .padding(.top, 12)
            } label: {
                Label(
                    viewModel.isLocalHashChainValid ? "Local activity verified" : "Check activity log",
                    systemImage: viewModel.isLocalHashChainValid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill"
                )
                .font(.subheadline.weight(.medium))
                .foregroundStyle(viewModel.isLocalHashChainValid ? PostkeyTheme.emerald : PostkeyTheme.coral)
            }
        }
    }
}

private enum ActivityFilter: String, CaseIterable {
    case all = "All", payments = "Payments", apps = "Apps"

    func includes(_ entry: AuthorizationLogEntry) -> Bool {
        switch self {
        case .all: true
        case .payments: entry.eventType.hasPrefix("APPROVAL_")
        case .apps:
            ["OAUTH_", "AGENT_", "BEARER_", "WORKER_PAIRED"].contains { entry.eventType.hasPrefix($0) }
        }
    }

    var symbol: String {
        switch self {
        case .all: "clock"
        case .payments: "arrow.up.right"
        case .apps: "square.grid.2x2"
        }
    }

    var emptyTitle: String {
        switch self {
        case .all: "No activity yet"
        case .payments: "No payments yet"
        case .apps: "No app activity yet"
        }
    }

    var message: String {
        switch self {
        case .all: "Decisions and changes you make on this iPhone will appear here."
        case .payments: "See what you send or decline on this iPhone."
        case .apps: "See which apps you allow or disconnect."
        }
    }
}

private extension AuthorizationLogEntry {
    var display: (title: String, icon: String, color: Color) {
        let accent = PostkeyTheme.accent
        let caution = PostkeyTheme.coral
        let success = PostkeyTheme.emerald
        switch eventType {
        case "APPROVAL_SIGNED_AND_BROADCAST": return ("Payment sent", "arrow.up.right", success)
        case "APPROVAL_REJECTED": return ("Request declined", "xmark", caution)
        case "APPROVAL_SUBMISSION_UNKNOWN": return ("Check transfer status", "clock", PostkeyTheme.amber)
        case "LOCAL_PANIC_FREEZE_ACTIVATED": return ("Wallet frozen", "snowflake", caution)
        case "PANIC_FREEZE_LIFTED": return ("Wallet unfrozen", "lock.open", success)
        case "WORKER_PAIRED": return ("Wallet linked", "link", accent)
        case "BEARER_TOKEN_MINTED": return ("App key created", "key", accent)
        case "BEARER_TOKEN_REVOKED": return ("App access removed", "xmark.circle", caution)
        case "OAUTH_CONSENT_APPROVED": return ("App access allowed", "link", success)
        case "OAUTH_CONSENT_DENIED": return ("App access denied", "xmark", caution)
        case "AGENT_MUTED": return ("App muted", "bell.slash", accent)
        case "AGENT_UNMUTED": return ("App unmuted", "bell", accent)
        case "BACKUP_VERIFIED": return ("Backup verified", "checkmark.seal", success)
        case "RECOVERY_KIT_EXPORTED": return ("Backup created", "externaldrive", accent)
        case "STANDARD_POCKET_CREATED": return ("Wallet created", "wallet.bifold", accent)
        case "SMART_POCKET_CREATED": return ("Smart wallet created", "wallet.bifold", accent)
        case "OFFLINE_RECOVERY_RESTORED": return ("Wallet restored", "arrow.counterclockwise", accent)
        case "ADDRESS_BOOK_ADDED": return ("Contact saved", "person", accent)
        case "DEVICE_KEM_ROTATED": return ("Device key updated", "key", accent)
        case "WORKER_LOG_ROLLBACK_DETECTED", "WORKER_LOG_EQUIVOCATION_DETECTED", "WORKER_LOG_HEAD_REJECTED":
            return ("Activity check failed", "exclamationmark.triangle", caution)
        default: return (eventType.replacingOccurrences(of: "_", with: " ").capitalized, "clock", accent)
        }
    }
}

private struct ActivityRow: View {
    let entry: AuthorizationLogEntry

    var body: some View {
        let display = entry.display
        HStack(spacing: 12) {
            PostkeyIcon(display.icon, color: display.color)
            ViewThatFits(in: .horizontal) {
                HStack {
                    Text(display.title).font(.subheadline.weight(.semibold)).fixedSize()
                    Spacer(minLength: 10)
                    time.fixedSize()
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(display.title).font(.subheadline.weight(.semibold))
                    time
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "chevron.right")
                .font(.caption.weight(.medium)).foregroundStyle(PostkeyTheme.textMuted)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private var time: some View {
        Text(entry.timestamp, format: .dateTime.hour().minute())
            .font(.footnote.monospacedDigit())
            .foregroundStyle(PostkeyTheme.textSecondary)
    }
}

private struct ActivityReceipt: View {
    let entry: AuthorizationLogEntry
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            AdaptivePageContainer {
                PostkeyIcon(entry.display.icon, color: entry.display.color)
                PostkeyHeading(entry.display.title)
                Text(entry.timestamp, format: .dateTime.day().month().year().hour().minute().second())
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                PostkeyCard {
                    Text(entry.summary).textSelection(.enabled)
                    if let id = entry.approvalId {
                        Divider()
                        Text("Request ID").font(.footnote.weight(.semibold))
                        Text(id).font(.footnote.monospaced()).textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("Activity details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
    }
}

// MARK: - Wallet backup, reached from Settings

struct WalletBackupView: View {
    @Bindable var viewModel: HistoryRecoveryViewModel
    @State private var showExportSheet = false
    @State private var showRestoreSheet = false

    var body: some View {
        AdaptiveColumns {
            if viewModel.pocketConfig?.pocketMode == .smartAccountP256 {
                SetupHeading(icon: "key.fill", title: "Ledger recovery",
                             subtitle: "If you lose this iPhone, use your Ledger to recover your smart wallet.")
            } else {
                SetupHeading(icon: "lock.doc.fill", title: "Keep a private copy",
                             subtitle: "Save your backup somewhere you can reach if you lose this iPhone. Keep the password separate.")
            }
        } detail: {
            if let status = viewModel.statusMessage { PostkeyBanner(.success, title: status) }
            if let error = viewModel.errorMessage { PostkeyBanner(.error, title: error) }
            if let pocket = viewModel.pocketConfig, pocket.pocketMode == .smartAccountP256 {
                if let ledger = pocket.ledgerBackupOwnerAddress {
                    PostkeyCard {
                        Text("Recovery address").font(.headline)
                        Text(ledger)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            } else {
                PostkeyPrimaryButton("Save a new backup", icon: "square.and.arrow.up") {
                    viewModel.statusMessage = nil
                    viewModel.errorMessage = nil
                    showExportSheet = true
                }
                PostkeySecondaryButton("Restore from backup", icon: "arrow.counterclockwise") {
                    viewModel.statusMessage = nil
                    viewModel.errorMessage = nil
                    showRestoreSheet = true
                }
                Text("Never send your backup or password to anyone, including an AI assistant.")
                    .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
        .navigationTitle("Wallet backup")
        .navigationBarTitleDisplayMode(.inline)
        .disabled(viewModel.isBusy)
        .onAppear {
            viewModel.statusMessage = nil
            viewModel.errorMessage = nil
        }
        .sheet(isPresented: $showExportSheet, onDismiss: {
            viewModel.clearExportedRecoveryKit()
            viewModel.exportPassphrase = ""
            viewModel.errorMessage = nil
        }) {
            BackupExportSheet(viewModel: viewModel)
        }
        .sheet(isPresented: $showRestoreSheet, onDismiss: {
            viewModel.offlineRestorePassphrase = ""
            viewModel.offlineRestoreKitInput = ""
            viewModel.offlineRestoreFileName = nil
            viewModel.errorMessage = nil
        }) {
            BackupImportSheet(
                backup: $viewModel.offlineRestoreKitInput, fileName: $viewModel.offlineRestoreFileName,
                password: $viewModel.offlineRestorePassphrase, error: $viewModel.errorMessage,
                isBusy: viewModel.isBusy, replacingWallet: true, open: viewModel.loadOfflineRestoreFile,
                restore: { await viewModel.performOfflineRestore() }
            )
        }
    }
}

private struct BackupExportSheet: View {
    @Bindable var viewModel: HistoryRecoveryViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var showBackupExporter = false
    @State private var confirmation = ""
    @State private var copied = false

    var body: some View {
        NavigationStack {
            AdaptivePageContainer {
                if let backup = viewModel.exportedRecoveryKitJson {
                    BackupFileLabel(name: "Postkey-Backup.postkey")
                    PostkeyHeading("Backup ready", subtitle: "Save the file somewhere you can access if you lose this phone.")
                    PostkeyPrimaryButton("Save backup file", icon: "square.and.arrow.down") {
                        showBackupExporter = true
                    }
                    PostkeySecondaryButton(copied ? "Copied for two minutes" : "Copy backup text", icon: "doc.on.doc") {
                        SensitivePasteboard.copy(backup)
                        copied = true
                    }
                } else {
                    PostkeyHeading("Protect your backup", subtitle: "You’ll need this password and the backup file to restore your wallet. Keep them in separate places.")
                    PostkeyCard {
                        PostkeyInputBox("New password") {
                            SecureField("At least 12 characters", text: $viewModel.exportPassphrase)
                                .textContentType(.newPassword)
                        }
                        PostkeyInputBox("Confirm password") {
                            SecureField("Enter it again", text: $confirmation)
                                .textContentType(.newPassword)
                        }
                        if !confirmation.isEmpty && confirmation != viewModel.exportPassphrase && !viewModel.isBusy {
                            Text("The passwords don’t match.")
                                .font(.footnote)
                                .foregroundStyle(PostkeyTheme.coral)
                        }
                        PostkeyPrimaryButton("Create backup", icon: "lock.open", isLoading: viewModel.isBusy) {
                            Task {
                                await viewModel.exportStandardRecoveryKit()
                                if viewModel.exportedRecoveryKitJson != nil {
                                    confirmation = ""
                                    showBackupExporter = true
                                }
                            }
                        }
                        .disabled(confirmation != viewModel.exportPassphrase || confirmation.count < 12)
                    }
                    .disabled(viewModel.isBusy)
                }

                if let error = viewModel.errorMessage {
                    PostkeyBanner(.error, title: error)
                }
            }
            .navigationTitle("Save a backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                        .disabled(viewModel.isBusy)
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
                    viewModel.statusMessage = "Encrypted backup saved."
                    viewModel.errorMessage = nil
                    dismiss()
                case .failure(let error):
                    viewModel.errorMessage = "Couldn’t save the file. \(error.localizedDescription)"
                }
            }
        }
        .interactiveDismissDisabled(viewModel.isBusy)
    }
}
