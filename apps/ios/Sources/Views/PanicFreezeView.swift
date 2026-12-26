import SwiftUI

/// 100% Offline-Capable Local Panic Freeze + Server Sync + Residual Risk Warning (DESIGN.md §5.2).
/// Pushed inside parent `NavigationStack` — NO nested `NavigationStack`!
/// Works without touching spending keys (`device-auth` only for server sync).
public struct PanicFreezeView: View {
    @Bindable public var viewModel: PanicFreezeViewModel

    public var body: some View {
        AdaptivePageContainer(spacing: 18) {
            statusCard

            if !viewModel.residualPendingTransactions.isEmpty || !viewModel.workerReportedPendingTxs.isEmpty {
                residualRiskWarningCard
            }

            if !viewModel.isLocallyFrozen {
                PostkeyCard {
                    PostkeyInputBox("Note (optional)") {
                        TextField("Why are you freezing?", text: $viewModel.freezeReasonInput)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }

                    PostkeyPrimaryButton(
                        "Freeze Wallet Now",
                        icon: "snowflake",
                        tint: PostkeyTheme.coral,
                        isLoading: viewModel.isSyncing
                    ) {
                        Task { await viewModel.triggerPanicFreeze() }
                    }
                    .disabled(viewModel.isSyncing)
                }
            } else {
                PostkeyPrimaryButton(
                    "Unfreeze Wallet",
                    icon: "play.circle.fill",
                    tint: PostkeyTheme.emerald,
                    isLoading: viewModel.isSyncing
                ) {
                    Task { await viewModel.liftPanicFreeze() }
                }
                .disabled(viewModel.isSyncing)
            }

            if let msg = viewModel.coordinatorSyncStatusMessage {
                PostkeyBanner(.info, title: "Sync status", message: msg)
            }

            PostkeyCard {
                Text("How Freeze Works")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("1. Stops all signing on this iPhone immediately — even with zero internet.\n2. Tells your Postkey server to pause all AI agents without needing Face ID.\n3. Clearly flags any already-sent transactions still waiting on-chain.")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
        .navigationTitle("Freeze Wallet")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
    }

    private var statusCard: some View {
        PostkeyCard(
            background: viewModel.isLocallyFrozen ? PostkeyTheme.coral.opacity(0.22) : PostkeyTheme.surface,
            borderColor: viewModel.isLocallyFrozen ? PostkeyTheme.coral : PostkeyTheme.emerald.opacity(0.45)
        ) {
            HStack(spacing: 10) {
                Image(systemName: viewModel.isLocallyFrozen ? "snowflake" : "checkmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(viewModel.isLocallyFrozen ? PostkeyTheme.coral : PostkeyTheme.emerald)
                Text(viewModel.isLocallyFrozen ? "Wallet Frozen" : "Wallet Active")
                    .font(.title2.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
            }

            Text(
                viewModel.isLocallyFrozen
                    ? (viewModel.isSyncedWithCoordinator
                        ? "Signing is blocked on both this iPhone and your server."
                        : "Signing is blocked offline on this iPhone. Your server will sync automatically when online.")
                    : "Freeze stops every new transaction immediately — even completely offline."
            )
            .font(.subheadline)
            .foregroundStyle(PostkeyTheme.textSecondary)
        }
    }

    /// Explicit Layer-3 Residual Risk Warning per DESIGN.md §5.2!
    private var residualRiskWarningCard: some View {
        PostkeyCard(
            background: PostkeyTheme.amber.opacity(0.18),
            borderColor: PostkeyTheme.amber
        ) {
            Label("Already-Sent Transactions Pending On-Chain", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.bold())
                .foregroundStyle(PostkeyTheme.amber)
            Text("Freezing stops all NEW approvals immediately, but transactions already sent to the blockchain cannot be recalled without replacing their nonce on-chain:")
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textPrimary)

            ForEach(viewModel.residualPendingTransactions) { tx in
                VStack(alignment: .leading, spacing: 3) {
                    Text("Chain \(tx.chainId) · Nonce #\(tx.nonce) · \(tx.state.rawValue)")
                        .font(.caption.bold())
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text("Tx: \(tx.txHash ?? "UNKNOWN — DO NOT AUTO-RETRY")")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PostkeyTheme.canvas.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            }

            let localIds = Set(viewModel.residualPendingTransactions.map(\.approvalId))
            ForEach(viewModel.workerReportedPendingTxs.filter { !localIds.contains($0.approvalId) }) { tx in
                VStack(alignment: .leading, spacing: 3) {
                    Text("\(tx.displayChain) · \(tx.state.rawValue)")
                        .font(.caption.bold())
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text("Tx: \(tx.txHash ?? "UNKNOWN — DO NOT AUTO-RETRY")")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PostkeyTheme.canvas.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }
}
