import SwiftUI

/// Push-independent live Pending Inbox (pull polling + foreground WebSocket).
/// Works 100% reliably even with APNs disabled!
public struct PendingInboxView: View {
    @Bindable public var viewModel: ApprovalInboxViewModel
    public let container: AppContainer

    public var body: some View {
        NavigationStack {
            List {
                if container.policyStore.isLocallyFrozen {
                    Section {
                        Label("LOCAL PANIC FREEZE ACTIVE — All signing is blocked offline.", systemImage: "snowflake")
                            .font(.subheadline.bold())
                            .foregroundStyle(.white)
                            .listRowBackground(Color.red)
                    }
                }

                if container.biometricRecovery.isSigningBlockedByBiometry,
                   let mode = container.policyStore.pocketConfig?.pocketMode {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Face ID / Touch ID Changed — Recovery Required", systemImage: "exclamationmark.lock.fill")
                                .font(.subheadline.bold())
                                .foregroundStyle(.white)
                            Text(container.biometricRecovery.recoveryGuidance(for: mode))
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.95))
                        }
                        .listRowBackground(Color.orange)
                    }
                }

                Section {
                    HStack {
                        Circle()
                            .fill(connectionColor)
                            .frame(width: 10, height: 10)
                        Text(container.inboxService.connectionState.rawValue)
                            .font(.subheadline)
                        Spacer()
                        if let last = container.inboxService.lastSyncedAt {
                            Text(last, style: .time)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if container.policyStore.pairedWorker == nil {
                        NavigationLink("Pair with Self-Hosted Cloudflare Worker") {
                            PairingScannerView(viewModel: PairingViewModel(container: container))
                        }
                        .font(.subheadline.bold())
                    }

                    if let result = viewModel.lastResultMessage {
                        Text(result)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                    if let err = container.inboxService.lastSyncError {
                        Text("Sync warning: \(err)")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                } header: {
                    Text("Live Pull Inbox Status")
                }

                Section("Pending Approvals (\(viewModel.visibleApprovals.count))") {
                    if viewModel.visibleApprovals.isEmpty {
                        ContentUnavailableView(
                            "No Pending Approvals",
                            systemImage: "tray",
                            description: Text("Agent proposals appear here live via pull polling and WebSockets, with or without APNs push.")
                        )
                    } else {
                        ForEach(viewModel.visibleApprovals) { item in
                            Button {
                                viewModel.selectedApproval = item
                            } label: {
                                approvalRow(item)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                if !viewModel.rejectedDecodeItems.isEmpty {
                    Section("Blocked / Unverified Proposals") {
                        ForEach(viewModel.rejectedDecodeItems, id: \.approvalId) { blocked in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Label("Blocked Locally", systemImage: "xmark.octagon.fill")
                                        .font(.caption.bold())
                                        .foregroundStyle(.red)
                                    Spacer()
                                    Text(blocked.requestCode)
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Text(blocked.reason)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !viewModel.mutedApprovals.isEmpty {
                    Section {
                        DisclosureGroup("Muted Agent Requests (\(viewModel.mutedApprovals.count))", isExpanded: $viewModel.showMutedRequests) {
                            ForEach(viewModel.mutedApprovals) { item in
                                Button {
                                    viewModel.selectedApproval = item
                                } label: {
                                    approvalRow(item)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Pending Inbox")
            .refreshable {
                await viewModel.refreshInbox()
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await viewModel.refreshInbox() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
            .sheet(item: $viewModel.selectedApproval) { model in
                ApprovalSheetView(
                    viewModel: viewModel,
                    model: model,
                    biometricRecovery: container.biometricRecovery,
                    pocketMode: container.policyStore.pocketConfig?.pocketMode ?? .standardEOA
                )
            }
        }
    }

    private func approvalRow(_ item: ClearSigningDisplayModel) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.guaranteed.intent.actionTitle)
                    .font(.headline)
                Spacer()
                Text(item.requestCode)
                    .font(.system(.caption, design: .monospaced))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.secondary.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
            }
            Text("\(item.guaranteed.spendAmountDisplay) on \(item.guaranteed.chainName)")
                .font(.subheadline.bold())
            HStack {
                Text("To: \(item.guaranteed.recipientAddressChecksummed.prefix(10))…\(item.guaranteed.recipientAddressChecksummed.suffix(6))")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                Spacer()
                if item.policyDecision.isBlocked {
                    Text("HARD BLOCKED")
                        .font(.caption2.bold())
                        .foregroundStyle(.red)
                } else if !item.estimated.warnings.isEmpty {
                    Text("\(item.estimated.warnings.count) warning(s)")
                        .font(.caption2.bold())
                        .foregroundStyle(.orange)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private var connectionColor: Color {
        switch container.inboxService.connectionState {
        case .websocketConnected: return .green
        case .polling: return .blue
        case .disconnected: return .orange
        }
    }
}
