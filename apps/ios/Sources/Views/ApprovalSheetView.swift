import SwiftUI

/// Strict 3-Section Clear-Signing Approval Sheet (DESIGN.md §5.1).
///
/// Layout invariants:
/// 1. Section 1 — Guaranteed On-Chain Constraints (decoded strictly locally from tx bytes via `PostkeyCore`).
/// 2. Section 2 — Estimated Outcome & Independent Checks (secondary RPC + price check + anti-poisoning alert).
/// 3. Section 3 — Untrusted Agent Context (ALWAYS collapsed by default & visually muted at bottom).
/// 4. Plain Request Code (ZERO green security shield!) + Biometric Approve / Reject actions.
public struct ApprovalSheetView: View {
    @Bindable public var viewModel: ApprovalInboxViewModel
    public let model: ClearSigningDisplayModel
    public let biometricRecovery: BiometricRecoveryManager
    public let pocketMode: PocketMode

    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if viewModel.isLocallyFrozen {
                        freezeBlockedBanner
                    }

                    if biometricRecovery.isSigningBlockedByBiometry {
                        biometryInvalidatedBanner
                    }

                    if case .hardBlock(let reasons) = model.policyDecision {
                        hardBlockedBanner(reasons: reasons)
                    }

                    // SECTION 1: GUARANTEED ON-CHAIN CONSTRAINTS
                    section1GuaranteedConstraints

                    // SECTION 2: ESTIMATED OUTCOME & INDEPENDENT CHECKS
                    section2EstimatedAndChecks

                    // SECTION 3: UNTRUSTED AGENT CONTEXT (COLLAPSED & MUTED AT BOTTOM)
                    section3UntrustedContext

                    // PLAIN REQUEST CODE (NO GREEN SECURITY SHIELD!)
                    plainRequestCodeRow

                    if let err = viewModel.errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                    }

                    actionButtons
                }
                .padding()
            }
            .navigationTitle("Review & Sign")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    // MARK: - Section 1: Guaranteed On-Chain Constraints

    private var section1GuaranteedConstraints: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("1. GUARANTEED ON-CHAIN CONSTRAINTS")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                Text("Decoded strictly on this iPhone from raw transaction bytes")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Divider()

            constraintRow(label: "Action", value: model.guaranteed.intent.actionTitle)
            constraintRow(label: "Network", value: "\(model.guaranteed.chainName) (Chain \(model.guaranteed.chainId))")
            constraintRow(label: "Exact Spend", value: model.guaranteed.spendAmountDisplay, emphasized: true)
            constraintRow(label: "Canonical Asset", value: model.guaranteed.spendAssetLabel)

            if let minOut = model.guaranteed.minimumReceiveDisplay,
               let minAsset = model.guaranteed.minimumReceiveAssetLabel {
                constraintRow(label: "Minimum Receive", value: "\(minOut) (\(minAsset))", emphasized: true)
            }

            if let adapter = model.guaranteed.swapAdapterLabel {
                constraintRow(label: "Swap Adapter", value: adapter)
            }

            if let deadline = model.guaranteed.onChainDeadline {
                constraintRow(label: "On-Chain Deadline", value: deadline.formatted(date: .abbreviated, time: .standard))
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Recipient")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    recipientTrustBadge(model.guaranteed.recipientTrust)
                }

                let isNewOrPoisoned = model.guaranteed.recipientTrust == .newRecipient || model.estimated.antiPoisoningMatch != nil
                MiddleHighlightAddressView(
                    address: model.guaranteed.recipientAddressChecksummed,
                    emphasizeMiddle: isNewOrPoisoned
                )
            }

            Divider()

            constraintRow(label: "Max Total Fee", value: model.guaranteed.maxTotalFeeNativeDisplay)
            constraintRow(label: "  L2 Gas Max", value: model.guaranteed.l2GasFeeNativeDisplay)
            constraintRow(label: "  Est. L1 Data Fee", value: model.guaranteed.estimatedL1DataFeeNativeDisplay)
            constraintRow(label: "Nonce", value: "#\(model.guaranteed.nonce)")
            constraintRow(label: "Expires", value: model.expiresAt.formatted(date: .omitted, time: .standard))
        }
        .padding()
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    // MARK: - Section 2: Estimated Outcome & Independent Checks

    private var section2EstimatedAndChecks: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("2. ESTIMATED OUTCOME & INDEPENDENT CHECKS")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                Text("Supporting evidence re-verified on phone — never replaces Section 1")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if let match = model.estimated.antiPoisoningMatch {
                VStack(alignment: .leading, spacing: 6) {
                    Label("ADDRESS POISONING WARNING", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.bold())
                        .foregroundStyle(.white)
                    Text("Recipient shares \(match.sharedPrefixCount) leading and \(match.sharedSuffixCount) trailing hex characters with '\(match.similarLabel)' (\(match.source)), but differs in the MIDDLE!")
                        .font(.caption)
                        .foregroundStyle(.white)
                    Text("Trusted \(match.similarLabel): \(match.similarAddress)")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.92))
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red, in: RoundedRectangle(cornerRadius: 10))
            }

            // Risk warning badges
            if !model.estimated.warnings.isEmpty {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 6)], alignment: .leading, spacing: 6) {
                    ForEach(model.estimated.warnings, id: \.self) { warning in
                        Text(warning.rawValue)
                            .font(.caption2.bold())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(warningColor(warning).opacity(0.18), in: Capsule())
                            .foregroundStyle(warningColor(warning))
                    }
                }
            }

            // Balance diffs
            ForEach(model.estimated.balanceDiffs) { diff in
                HStack {
                    Text(diff.assetSymbol)
                        .font(.subheadline)
                    Spacer()
                    Text(diff.deltaDisplay)
                        .font(.subheadline.monospacedDigit().bold())
                        .foregroundStyle(diff.isOutflow ? .red : .green)
                }
            }

            Text(model.estimated.simulationStatus)
                .font(.caption)
                .foregroundStyle(.secondary)

            if let blockHash = model.estimated.simulationBlockHash {
                Text("Pinned Block: \(blockHash.prefix(18))…")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            if let priceSummary = model.estimated.independentPriceCheckSummary {
                Label(priceSummary, systemImage: "chart.line.uptrend.xyaxis")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    // MARK: - Section 3: Untrusted Agent Context (Collapsed & Muted at Bottom)

    private var section3UntrustedContext: some View {
        DisclosureGroup(isExpanded: $viewModel.isUntrustedContextExpanded) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Agent-supplied metadata is UNTRUSTED and CANNOT verify amounts or recipients.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                HStack {
                    Text("Agent:")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    Text(model.untrustedContext.sanitizedAgentName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let reason = model.untrustedContext.sanitizedStatedReason, !reason.isEmpty {
                    Text("Stated reason: \(reason)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.top, 6)
        } label: {
            Text("3. Untrusted Agent Context (Collapsed)")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding()
        .background(Color(.tertiarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
    }

    // MARK: - Plain Request Code (Explicitly NO Green Security Shield!)

    private var plainRequestCodeRow: some View {
        HStack {
            Text("Request Code")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(model.requestCode)
                .font(.system(.subheadline, design: .monospaced))
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Color.secondary.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))
                .foregroundStyle(.primary)
        }
        .padding(.horizontal, 4)
        .accessibilityLabel("Plain Request Code \(model.requestCode)")
    }

    // MARK: - Actions

    private var actionButtons: some View {
        VStack(spacing: 10) {
            // HARD SECURITY RULE: Never show an active Sign/Approve button when policy hard-blocks!
            if !model.policyDecision.isBlocked {
                Button {
                    Task { await viewModel.approveSelected() }
                } label: {
                    HStack {
                        if viewModel.isProcessing {
                            ProgressView().tint(.white)
                        } else {
                            Image(systemName: "faceid")
                        }
                        Text("Approve & Broadcast Directly")
                            .fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                    .padding()
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isProcessing || !viewModel.canApprove(model))
            }

            HStack(spacing: 10) {
                Button(role: .destructive) {
                    Task { await viewModel.rejectSelected() }
                } label: {
                    Text("Reject")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isProcessing)

                Button {
                    Task { await viewModel.muteSelectedAgent() }
                } label: {
                    Text("Mute Agent")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isProcessing)
            }
        }
    }

    // MARK: - Banners & Helpers

    private var freezeBlockedBanner: some View {
        Label("LOCAL PANIC FREEZE ACTIVE — All signing is blocked offline on this device.", systemImage: "snowflake")
            .font(.footnote.bold())
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
    }

    private var biometryInvalidatedBanner: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Biometry Enrollment Changed — Recovery Required", systemImage: "exclamationmark.lock.fill")
                .font(.footnote.bold())
                .foregroundStyle(.white)
            Text(biometricRecovery.recoveryGuidance(for: pocketMode))
                .font(.caption)
                .foregroundStyle(.white.opacity(0.95))
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange, in: RoundedRectangle(cornerRadius: 12))
    }

    private func hardBlockedBanner(reasons: [String]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("HARD-BLOCKED BY LOCAL POLICY (NO SIGN BUTTON)", systemImage: "xmark.octagon.fill")
                .font(.footnote.bold())
                .foregroundStyle(.white)
            ForEach(reasons, id: \.self) { reason in
                Text("• \(reason)")
                    .font(.caption)
                    .foregroundStyle(.white)
            }
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
    }

    private func constraintRow(label: String, value: String, emphasized: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(emphasized ? .subheadline.bold() : .subheadline)
                .multilineTextAlignment(.trailing)
        }
    }

    @ViewBuilder
    private func recipientTrustBadge(_ status: RecipientTrustStatus) -> some View {
        switch status {
        case .ownPocket:
            badgePill("Own Pocket", color: .blue)
        case .externalVault(let label):
            badgePill("Self-Transfer · \(label)", color: .indigo)
        case .addressBook(let label):
            badgePill("Address Book · \(label)", color: .green)
        case .knownOutboundHistory:
            badgePill("Prior Outbound", color: .teal)
        case .newRecipient:
            badgePill("NEW RECIPIENT", color: .orange)
        }
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.18), in: Capsule())
            .foregroundStyle(color)
    }

    private func warningColor(_ code: PolicyWarningCode) -> Color {
        switch code {
        case .poisoningSuspected, .priceSlippageExceeded, .homoglyphDetected:
            return .red
        case .newRecipient, .unverifiedContract, .priceUnavailable, .secondaryRpcUnavailable, .highFeeRatio, .quoteStaleRequoteRequired:
            return .orange
        case .selfTransferExternalVault, .usdtLegacyZeroReset:
            return .blue
        }
    }
}
