import SwiftUI

/// 100% Offline-Capable Local Panic Freeze + Coordinator Freeze + Residual Risk Warning (DESIGN.md §5.2).
/// Works without touching spending keys (`device-auth` only for Coordinator sync).
public struct PanicFreezeView: View {
    @Bindable public var viewModel: PanicFreezeViewModel

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    statusCard

                    if !viewModel.residualPendingTransactions.isEmpty || !viewModel.workerReportedPendingTxs.isEmpty {
                        residualRiskWarningCard
                    }

                    if !viewModel.isLocallyFrozen {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Reason (recorded in hash-chained audit log)")
                                .font(.caption.bold())
                                .foregroundStyle(.secondary)
                            TextField("Reason", text: $viewModel.freezeReasonInput)
                                .textFieldStyle(.roundedBorder)

                            Button(role: .destructive) {
                                Task { await viewModel.triggerPanicFreeze() }
                            } label: {
                                Label("ACTIVATE PANIC FREEZE NOW", systemImage: "snowflake")
                                    .font(.headline)
                                    .frame(maxWidth: .infinity)
                                    .padding()
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .disabled(viewModel.isSyncing)
                        }
                    } else {
                        Button {
                            Task { await viewModel.liftPanicFreeze() }
                        } label: {
                            Label("Lift Panic Freeze (Resume Signing)", systemImage: "play.circle")
                                .frame(maxWidth: .infinity)
                                .padding()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(viewModel.isSyncing)
                    }

                    if let msg = viewModel.coordinatorSyncStatusMessage {
                        Text(msg)
                            .font(.footnote)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
                    }

                    explanationCard
                }
                .padding()
            }
            .navigationTitle("Panic Freeze")
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: viewModel.isLocallyFrozen ? "snowflake" : "checkmark.shield")
                    .font(.title2)
                Text(viewModel.isLocallyFrozen ? "WALLET FROZEN" : "Wallet Active")
                    .font(.title2.bold())
                Spacer()
            }
            .foregroundStyle(viewModel.isLocallyFrozen ? .white : .primary)

            Text(
                viewModel.isLocallyFrozen
                    ? (viewModel.isSyncedWithCoordinator
                        ? "Local phone signer is FROZEN and Coordinator freeze is synced."
                        : "Local phone signer is FROZEN OFFLINE. Coordinator freeze will auto-sync once network returns.")
                    : "Tap Panic Freeze at any time to immediately halt all signing on this device — even completely offline."
            )
            .font(.subheadline)
            .foregroundStyle(viewModel.isLocallyFrozen ? .white.opacity(0.92) : .secondary)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(viewModel.isLocallyFrozen ? Color.red : Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    /// Explicit Layer-3 Residual Risk Warning per DESIGN.md §5.2!
    private var residualRiskWarningCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("RESIDUAL RISK: ALREADY-BROADCAST PENDING TXS", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.bold())
                .foregroundStyle(.white)
            Text("Freezing stops ALL future signing immediately, but CANNOT recall transactions already sent to the mempool/bundler without submitting an explicit on-chain nonce replacement:")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.95))

            ForEach(viewModel.residualPendingTransactions) { tx in
                VStack(alignment: .leading, spacing: 3) {
                    Text("Chain \(tx.chainId) · Nonce #\(tx.nonce) · State: \(tx.state.rawValue)")
                        .font(.caption.bold())
                        .foregroundStyle(.white)
                    Text("TxHash: \(tx.txHash ?? "UNKNOWN — DO NOT AUTO-RETRY")")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.9))
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.black.opacity(0.22), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange, in: RoundedRectangle(cornerRadius: 14))
    }

    private var explanationCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Three-Layer Freeze Architecture")
                .font(.headline)
            Text("1. Local Phone Freeze: Persists synchronously offline and refuses every sign call in PostkeyCore.\n2. Coordinator Freeze: Synchronously blocks new quotes & approvals in WalletCoordinatorDO (bypassing KV lag) using device-auth — no Face ID spending unlock required.\n3. Residual Risk Disclosure: Surfaces any in-flight broadcast transactions above.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
    }
}
