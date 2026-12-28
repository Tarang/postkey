import SwiftUI

public struct PanicFreezeView: View {
    @Bindable public var viewModel: PanicFreezeViewModel
    @State private var confirmResume = false
    @State private var addingNote = false

    private var frozen: Bool { viewModel.isLocallyFrozen }
    private var activeColor: Color { frozen ? PostkeyTheme.cyan : PostkeyTheme.accent }

    public var body: some View {
        AdaptiveColumns {
            PostkeyCard {
                VStack(spacing: 14) {
                    Image(systemName: frozen ? "snowflake" : "lock.open.fill")
                        .font(.system(size: 36, weight: .medium))
                        .foregroundStyle(activeColor)
                        .frame(width: 82, height: 82)
                        .background(activeColor.opacity(0.11), in: Circle())
                        .overlay(Circle().stroke(activeColor.opacity(0.15), lineWidth: 1).padding(-7))
                        .padding(.vertical, 10)
                        .accessibilityHidden(true)
                    Text(frozen ? "Wallet frozen" : "Wallet active")
                        .font(.title.bold()).accessibilityAddTraits(.isHeader)
                    Text(frozen
                         ? "You can’t approve payments on this iPhone until you unfreeze your wallet."
                         : "Stop new payments on this iPhone immediately, even when you’re offline.")
                        .foregroundStyle(PostkeyTheme.textSecondary)
                        .lineSpacing(2)
                }
                .fixedSize(horizontal: false, vertical: true)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.bottom, 8)
                if frozen {
                    PostkeyPrimaryButton("Unfreeze wallet", icon: "lock.open", isLoading: viewModel.isSyncing) {
                        confirmResume = true
                    }
                    .disabled(viewModel.isSyncing)
                    .alert("Allow new approvals?", isPresented: $confirmResume) {
                        Button("Unfreeze wallet") { Task { await viewModel.liftPanicFreeze() } }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("You’ll be able to approve payments again on this iPhone.")
                    }
                } else {
                    PostkeyPrimaryButton("Freeze wallet now", icon: "snowflake", tint: PostkeyTheme.coral,
                                         isLoading: viewModel.isSyncing) {
                        Task { await viewModel.triggerPanicFreeze() }
                    }.disabled(viewModel.isSyncing)
                    DisclosureGroup("Add a reason (optional)", isExpanded: $addingNote) {
                        PostkeyInputBox("Shared with your server") {
                            TextField("Short note", text: $viewModel.freezeReasonInput, axis: .vertical)
                                .lineLimit(1...3)
                        }.padding(.top, 10)
                    }
                    .font(.subheadline)
                    .frame(minHeight: 44)
                }
            }
            if let status = viewModel.coordinatorSyncStatusMessage {
                PostkeyBanner(.info, title: status)
            } else if frozen && !viewModel.isSyncedWithCoordinator {
                PostkeyBanner(.info, title: "Waiting for server confirmation")
            }
        } detail: {
            if !viewModel.residualPendingTransactions.isEmpty || !viewModel.workerReportedPendingTxs.isEmpty {
                pendingTransactions
            }

            PostkeyCard {
                Text("What changes").font(.title3.bold()).accessibilityAddTraits(.isHeader)
                effect("iphone", "On this iPhone", "Freezing blocks new approvals without needing to unlock your wallet.")
                Divider()
                effect("link", "Connected apps", "When online, Postkey also asks the server to pause requests from apps.")
                Divider()
                effect("clock.arrow.circlepath", "Earlier payments", "Payments you already sent can still go through.")
            }
        }
        .navigationTitle("Freeze wallet")
        .navigationBarTitleDisplayMode(.inline)
        .sensoryFeedback(.impact, trigger: frozen)
    }

    private func effect(_ icon: String, _ title: String, _ message: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).foregroundStyle(PostkeyTheme.accent).frame(width: 24).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.body.weight(.semibold))
                Text(message).font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
            }.fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    private var pendingTransactions: some View {
        PostkeyCard {
            Label("Check earlier payments", systemImage: "exclamationmark.triangle.fill")
                .font(.headline)
                .foregroundStyle(PostkeyTheme.amber)
            Text("A freeze can’t recall these transactions. Check their status before trying again.")
                .font(.subheadline)

            ForEach(viewModel.residualPendingTransactions) { tx in
                let chain = SupportedChain.byChainId(tx.chainId)?.displayName ?? "Chain \(tx.chainId)"
                transaction(chain, nonce: tx.nonce, state: tx.state, hash: tx.txHash)
            }

            let localIds = Set(viewModel.residualPendingTransactions.map(\.approvalId))
            ForEach(viewModel.workerReportedPendingTxs.filter { !localIds.contains($0.approvalId) }) { tx in
                transaction(tx.displayChain, nonce: tx.nonce, state: tx.state, hash: tx.txHash)
            }
        }
    }

    private func transaction(_ chain: String, nonce: UInt64?, state: ApprovalState, hash: String?) -> some View {
        let status = state.rawValue.replacingOccurrences(of: "_", with: " ").lowercased()
        return VStack(alignment: .leading, spacing: 6) {
            Divider()
            Text("\(chain) · \(status)").font(.subheadline.bold())
            if let nonce {
                Text("Transaction number \(nonce)").font(.footnote)
            }
            Text(hash ?? "Status unknown. Don’t send again.")
                .font(.system(.footnote, design: .monospaced))
                .foregroundStyle(PostkeyTheme.textSecondary)
                .textSelection(.enabled)
        }
    }
}
