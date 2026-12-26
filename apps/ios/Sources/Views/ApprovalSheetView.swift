import SwiftUI

/// Strict 3-Section Clear-Signing Approval Sheet (DESIGN.md §5.1).
///
/// SECURITY INVARIANTS PRESERVED 100%:
/// 1. Section 1 — Guaranteed On-Chain Constraints (decoded strictly locally from raw tx bytes via `PostkeyCore`).
/// 2. Section 2 — Estimated Outcome & Independent Checks (secondary RPC + price check + anti-poisoning alert).
/// 3. Section 3 — Untrusted Agent Context (ALWAYS collapsed by default & visually muted at bottom).
/// 4. Plain Request Code (ZERO green security shield!) + Biometric Approve / Reject actions.
/// 5. Full 42-char `MiddleHighlightAddressView` with MIDDLE 16 chars highlighted for new/poisoned recipients.
/// 6. Modal sheet ALWAYS has top-left Close button and adaptive foldable width!
public struct ApprovalSheetView: View {
    @Bindable public var viewModel: ApprovalInboxViewModel
    public let model: ClearSigningDisplayModel
    public let biometricRecovery: BiometricRecoveryManager
    public let pocketMode: PocketMode

    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 16) {
                if viewModel.isLocallyFrozen {
                    PostkeyBanner(
                        .error,
                        title: "Wallet Frozen",
                        message: "All signing is blocked offline on this iPhone."
                    )
                }

                if biometricRecovery.isSigningBlockedByBiometry {
                    PostkeyBanner(
                        .warning,
                        title: biometricRecovery.plainBannerTitle,
                        message: biometricRecovery.plainRecoveryGuidance(for: pocketMode)
                    )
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
                    PostkeyBanner(.error, title: "Couldn't complete transaction", message: err)
                }
            } footer: {
                StickyActionBar {
                    actionButtons
                }
            }
            .navigationTitle("Review & Approve")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    // MARK: - Section 1: Guaranteed On-Chain Constraints

    private var section1GuaranteedConstraints: some View {
        PostkeyCard(borderColor: PostkeyTheme.accent.opacity(0.45)) {
            VStack(alignment: .leading, spacing: 2) {
                Text("1. GUARANTEED ON-CHAIN DETAILS")
                    .font(.caption.weight(.bold))
                    .tracking(0.6)
                    .foregroundStyle(PostkeyTheme.cyan)
                Text("Decoded directly on this iPhone from raw transaction bytes")
                    .font(.caption2)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            Divider().overlay(PostkeyTheme.border)

            constraintRow(label: "Action", value: model.guaranteed.intent.actionTitle)
            constraintRow(label: "Network", value: "\(model.guaranteed.chainName) (\(model.guaranteed.chainId))")
            constraintRow(label: "Exact Spend", value: model.guaranteed.spendAmountDisplay, emphasized: true)
            constraintRow(label: "Token", value: model.guaranteed.spendAssetLabel)

            if let minOut = model.guaranteed.minimumReceiveDisplay,
               let minAsset = model.guaranteed.minimumReceiveAssetLabel {
                constraintRow(label: "Minimum Receive", value: "\(minOut) (\(minAsset))", emphasized: true)
            }

            if let adapter = model.guaranteed.swapAdapterLabel {
                constraintRow(label: "Swap Router", value: adapter)
            }

            if let deadline = model.guaranteed.onChainDeadline {
                constraintRow(label: "Deadline", value: deadline.formatted(date: .abbreviated, time: .standard))
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Recipient")
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    Spacer()
                    recipientTrustBadge(model.guaranteed.recipientTrust)
                }

                let isNewOrPoisoned = model.guaranteed.recipientTrust == .newRecipient || model.estimated.antiPoisoningMatch != nil
                MiddleHighlightAddressView(
                    address: model.guaranteed.recipientAddressChecksummed,
                    emphasizeMiddle: isNewOrPoisoned
                )
            }

            Divider().overlay(PostkeyTheme.border)

            constraintRow(label: "Max Total Fee", value: model.guaranteed.maxTotalFeeNativeDisplay)
            constraintRow(label: "  Execution Max", value: model.guaranteed.l2GasFeeNativeDisplay)
            constraintRow(label: "  Est. Data Fee", value: model.guaranteed.estimatedL1DataFeeNativeDisplay)
            constraintRow(label: "Nonce", value: "#\(model.guaranteed.nonce)")
            constraintRow(label: "Expires", value: model.expiresAt.formatted(date: .omitted, time: .standard))
        }
    }

    // MARK: - Section 2: Estimated Outcome & Independent Checks

    private var section2EstimatedAndChecks: some View {
        PostkeyCard {
            VStack(alignment: .leading, spacing: 2) {
                Text("2. INDEPENDENT PHONE CHECKS")
                    .font(.caption.weight(.bold))
                    .tracking(0.6)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                Text("Supporting checks verified on this iPhone — never replaces Section 1")
                    .font(.caption2)
                    .foregroundStyle(PostkeyTheme.textMuted)
            }

            if let match = model.estimated.antiPoisoningMatch {
                VStack(alignment: .leading, spacing: 6) {
                    Label("ADDRESS SPOOFING WARNING", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.bold())
                        .foregroundStyle(.white)
                    Text("Recipient shares \(match.sharedPrefixCount) leading and \(match.sharedSuffixCount) trailing characters with '\(match.similarLabel)' (\(match.source)), but differs in the MIDDLE!")
                        .font(.caption)
                        .foregroundStyle(.white)
                    Text("Trusted \(match.similarLabel): \(match.similarAddress)")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.92))
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PostkeyTheme.coral, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }

            if !model.estimated.warnings.isEmpty {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 6)], alignment: .leading, spacing: 6) {
                    ForEach(model.estimated.warnings, id: \.self) { warning in
                        PostkeyStatusBadge(warning.rawValue, color: warningColor(warning))
                    }
                }
            }

            ForEach(model.estimated.balanceDiffs) { diff in
                HStack {
                    Text(diff.assetSymbol)
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Spacer()
                    Text(diff.deltaDisplay)
                        .font(.subheadline.monospacedDigit().bold())
                        .foregroundStyle(diff.isOutflow ? PostkeyTheme.coral : PostkeyTheme.emerald)
                }
            }

            Text(model.estimated.simulationStatus)
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)

            if let blockHash = model.estimated.simulationBlockHash {
                Text("Checked block: \(blockHash.prefix(18))…")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(PostkeyTheme.textMuted)
            }

            if let priceSummary = model.estimated.independentPriceCheckSummary {
                Label(priceSummary, systemImage: "chart.line.uptrend.xyaxis")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
    }

    // MARK: - Section 3: Untrusted Agent Context (ALWAYS Collapsed & Visually Muted at Bottom!)

    private var section3UntrustedContext: some View {
        PostkeyCard(background: PostkeyTheme.canvas, borderColor: PostkeyTheme.border.opacity(0.7), padding: 14) {
            DisclosureGroup(isExpanded: $viewModel.isUntrustedContextExpanded) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Agent text is UNTRUSTED and cannot verify amounts or recipients.")
                        .font(.caption2)
                        .foregroundStyle(PostkeyTheme.textMuted)
                    HStack {
                        Text("Agent:")
                            .font(.caption.bold())
                            .foregroundStyle(PostkeyTheme.textMuted)
                        Text(model.untrustedContext.sanitizedAgentName)
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                    if let reason = model.untrustedContext.sanitizedStatedReason, !reason.isEmpty {
                        Text("Stated reason: \(reason)")
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                }
                .padding(.top, 6)
            } label: {
                Text("3. Untrusted Agent Note (Collapsed)")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textMuted)
            }
        }
    }

    // MARK: - Plain Request Code (Explicitly NO Green Security Shield!)

    private var plainRequestCodeRow: some View {
        HStack {
            Text("Request Code")
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)
            Spacer()
            Text(model.requestCode)
                .font(.system(.subheadline, design: .monospaced))
                .foregroundStyle(PostkeyTheme.textPrimary)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 8))
        }
        .padding(.horizontal, 4)
        .accessibilityLabel("Plain Request Code \(model.requestCode)")
    }

    // MARK: - Sticky Actions

    private var actionButtons: some View {
        VStack(spacing: 10) {
            // HARD SECURITY RULE: Never show an active Sign/Approve button when policy hard-blocks!
            if !model.policyDecision.isBlocked {
                PostkeyPrimaryButton(
                    "Approve & Send with Face ID",
                    icon: "faceid",
                    tint: PostkeyTheme.accent,
                    isLoading: viewModel.isProcessing
                ) {
                    Task { await viewModel.approveSelected() }
                }
                .disabled(viewModel.isProcessing || !viewModel.canApprove(model))
            }

            HStack(spacing: 10) {
                PostkeySecondaryButton("Reject", foreground: PostkeyTheme.coral) {
                    Task { await viewModel.rejectSelected() }
                }
                .disabled(viewModel.isProcessing)

                PostkeySecondaryButton("Mute Agent", foreground: PostkeyTheme.textSecondary) {
                    Task { await viewModel.muteSelectedAgent() }
                }
                .disabled(viewModel.isProcessing)
            }
        }
    }

    // MARK: - Helpers

    private func hardBlockedBanner(reasons: [String]) -> some View {
        PostkeyCard(background: PostkeyTheme.coral.opacity(0.22), borderColor: PostkeyTheme.coral) {
            Label("BLOCKED BY PHONE SAFETY POLICY", systemImage: "xmark.octagon.fill")
                .font(.footnote.bold())
                .foregroundStyle(.white)
            ForEach(reasons, id: \.self) { reason in
                Text("• \(reason)")
                    .font(.caption)
                    .foregroundStyle(.white)
            }
        }
    }

    private func constraintRow(label: String, value: String, emphasized: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)
            Spacer()
            Text(value)
                .font(emphasized ? .subheadline.bold() : .subheadline)
                .foregroundStyle(PostkeyTheme.textPrimary)
                .multilineTextAlignment(.trailing)
        }
    }

    @ViewBuilder
    private func recipientTrustBadge(_ status: RecipientTrustStatus) -> some View {
        switch status {
        case .ownPocket:
            PostkeyStatusBadge("Own Wallet", color: PostkeyTheme.cyan)
        case .externalVault(let label):
            PostkeyStatusBadge("Self-Transfer · \(label)", color: PostkeyTheme.accent)
        case .addressBook(let label):
            PostkeyStatusBadge("Contact · \(label)", color: PostkeyTheme.emerald)
        case .knownOutboundHistory:
            PostkeyStatusBadge("Past Recipient", color: PostkeyTheme.cyan)
        case .newRecipient:
            PostkeyStatusBadge("NEW RECIPIENT", color: PostkeyTheme.amber)
        }
    }

    private func warningColor(_ code: PolicyWarningCode) -> Color {
        switch code {
        case .poisoningSuspected, .priceSlippageExceeded, .homoglyphDetected:
            return PostkeyTheme.coral
        case .newRecipient, .unverifiedContract, .priceUnavailable, .secondaryRpcUnavailable, .highFeeRatio, .quoteStaleRequoteRequired:
            return PostkeyTheme.amber
        case .selfTransferExternalVault, .usdtLegacyZeroReset:
            return PostkeyTheme.cyan
        }
    }
}
