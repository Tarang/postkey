import SwiftUI
import UniformTypeIdentifiers

public struct HistoryRecoveryView: View {
    @Bindable public var viewModel: HistoryRecoveryViewModel

    @State private var filter: ActivityFilter = .all
    @State private var eventLimit = 20
    @State private var copiedReceipts = false
    @State private var selection: AuthorizationLogEntry?
    @Environment(\.dynamicTypeSize) private var typeSize

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                if let status = viewModel.statusMessage { PostkeyBanner(.success, title: status) }
                if let error = viewModel.errorMessage { PostkeyBanner(.error, title: error) }
                if !viewModel.isLocalHashChainValid {
                    PostkeyBanner(.error, title: "Activity check failed", message: "The record on this iPhone appears incomplete or changed.")
                }

                if typeSize.isAccessibilitySize {
                    activityPicker.pickerStyle(.menu)
                } else {
                    activityPicker.pickerStyle(.segmented)
                }
                if filter == .all, let setup = viewModel.currentWalletSetup {
                    setupReceipt(setup)
                }
            } detail: {
                timeline
                verificationCard
            }
            .navigationTitle("Activity")
            .refreshable {
                if viewModel.isPaired && !viewModel.isBusy {
                    await viewModel.syncWorkerAuditLog()
                }
            }
            .sheet(item: $selection) { entry in
                ActivityReceipt(entry: entry, currentAddress: viewModel.pocketConfig?.pocketAddress)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
        }
    }

    private var activityPicker: some View {
        Picker("Activity type", selection: $filter) {
            ForEach(ActivityFilter.allCases, id: \.self) { item in
                Text(item.rawValue).tag(item)
            }
        }
        .onChange(of: filter) { _, _ in eventLimit = 20 }
    }

    private func setupReceipt(_ entry: AuthorizationLogEntry) -> some View {
        Button { selection = entry } label: {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("This wallet", systemImage: entry.display.icon)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.accent)
                    Spacer(minLength: 8)
                    Image(systemName: "arrow.up.right")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(PostkeyTheme.textSecondary)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 5) {
                    Text(entry.display.title)
                        .font(.title2.bold()).tracking(-0.45)
                    Text(entry.timestamp, format: .dateTime.month(.wide).day().year().hour().minute())
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
                Text(entry.setupExplanation ?? entry.summary)
                    .font(.subheadline)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
                Label("Compare address", systemImage: "text.viewfinder")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.accent)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(PostkeyTheme.flame.opacity(0.085), in: RoundedRectangle(cornerRadius: 24, style: .continuous))
            .contentShape(Rectangle())
            .accessibilityElement(children: .combine)
            .accessibilityHint("Show the full wallet address and setup receipt.")
        }
        .buttonStyle(PostkeyPressStyle())
    }

    @ViewBuilder private var timeline: some View {
        let pinned = filter == .all ? viewModel.currentWalletSetup?.id : nil
        let events = viewModel.localLogEntries.filter { filter.includes($0) && $0.id != pinned }
        if events.isEmpty && pinned == nil {
            ContentUnavailableView(filter.emptyTitle, systemImage: filter.symbol, description: Text(filter.message))
        } else {
            let days = Dictionary(grouping: events.prefix(eventLimit)) {
                Calendar.current.startOfDay(for: $0.timestamp)
            }
            ForEach(days.keys.sorted(by: >), id: \.self) { day in
                VStack(alignment: .leading, spacing: 0) {
                    dayHeading(day)
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                        .padding(.bottom, 6)
                    let entries = days[day] ?? []
                    ForEach(entries) { entry in
                        if entry.id != entries.first?.id { Divider().padding(.leading, 52) }
                        Button { selection = entry } label: {
                            ActivityRow(entry: entry)
                                .padding(.vertical, 10)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(PostkeyPressStyle())
                    }
                }
                .padding(.top, 4)
            }
            if events.count > eventLimit {
                PostkeySecondaryButton("Show earlier activity", icon: "chevron.down") { eventLimit += 20 }
            }
        }
    }

    private func dayHeading(_ date: Date) -> Text {
        if Calendar.current.isDateInToday(date) { return Text("Today") }
        if Calendar.current.isDateInYesterday(date) { return Text("Yesterday") }
        return Text(date, format: .dateTime.day().month(.wide).year())
    }

    private var verificationCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Only actions taken on this iPhone appear here. Incoming transfers aren’t listed.")
                .font(.footnote)
                .foregroundStyle(PostkeyTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Saved events · \(viewModel.localLogEntries.count)")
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
                    viewModel.isLocalHashChainValid ? "Verified local log and receipts" : "Check activity log",
                    systemImage: viewModel.isLocalHashChainValid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill"
                )
                .font(.subheadline.weight(.medium))
                .foregroundStyle(viewModel.isLocalHashChainValid ? PostkeyTheme.textPrimary : PostkeyTheme.coral)
                .frame(minHeight: 44)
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
    var setupExplanation: String? {
        switch eventType {
        case "STANDARD_POCKET_CREATED": return "Postkey created a new address. The password protects its backup file."
        case "SMART_POCKET_CREATED": return "Postkey created a smart wallet with Ledger recovery."
        case "WALLET_ACCOUNT_IMPORTED": return "You added this account from a recovery phrase on this iPhone."
        case "OFFLINE_RECOVERY_RESTORED": return "Postkey recovered this address from an encrypted Postkey backup."
        default: return nil
        }
    }

    var display: (title: String, icon: String, color: Color) {
        let accent = PostkeyTheme.accent
        let caution = PostkeyTheme.coral
        let success = PostkeyTheme.emerald
        switch eventType {
        case "APPROVAL_SIGNED_AND_BROADCAST": return ("Payment submitted", "arrow.up.right", accent)
        case "APPROVAL_CONFIRMED": return ("Payment confirmed", "checkmark.circle", success)
        case "APPROVAL_REVERTED": return ("Payment failed", "xmark.circle", caution)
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
        case "WALLET_ACCOUNT_IMPORTED": return ("Account imported", "wallet.bifold", success)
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
    let currentAddress: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            AdaptivePageContainer {
                PostkeyIcon(entry.display.icon, color: entry.display.color)
                PostkeyHeading(entry.display.title)
                Text(entry.timestamp, format: .dateTime.day().month().year().hour().minute().second())
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                if let address = entry.setupAddress, let explanation = entry.setupExplanation {
                    Text(explanation).font(.body).lineSpacing(3)
                    VStack(alignment: .leading, spacing: 10) {
                        Text(currentAddress.flatMap(AddressFormatting.normalizeLowercase) == address
                             ? "Current wallet address" : "Address at time of setup")
                            .font(.headline)
                            .accessibilityAddTraits(.isHeader)
                        MiddleHighlightAddressView(address: address, emphasizeMiddle: false)
                        Text("Choose the same network in your other wallet and compare every character. Each address has its own balance.")
                            .font(.subheadline).lineSpacing(2)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                    .privacySensitive()
                    DisclosureGroup("Original receipt") {
                        receipt.padding(.top, 10)
                    }
                } else {
                    receipt
                }
            }
            .navigationTitle("Activity details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
    }

    private var receipt: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: entry.summary).textSelection(.enabled)
            if let id = entry.approvalId {
                Divider()
                Text("Request ID").font(.footnote.weight(.semibold))
                Text(verbatim: id).font(.footnote.monospaced()).textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .privacySensitive()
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
                Text("Use a backup for this address. To restore a different account, choose Add wallet from the wallet menu.")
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
                    PostkeyHeading("Protect your backup", subtitle: "Create a password for this copy. Older backup files still use their original passwords.")
                    PostkeyCard {
                        BackupPasswordFields(password: $viewModel.exportPassphrase, confirmation: $confirmation)
                        PostkeyPrimaryButton("Create backup", icon: "lock.fill", isLoading: viewModel.isBusy) {
                            Task {
                                await viewModel.exportStandardRecoveryKit()
                                if viewModel.exportedRecoveryKitJson != nil {
                                    confirmation = ""
                                    showBackupExporter = true
                                }
                            }
                        }
                        .disabled(BackupInput.newPasswordIssue(viewModel.exportPassphrase) != nil
                                  || confirmation != viewModel.exportPassphrase)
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
