import SwiftUI

/// Keep transaction terms, independent checks and app-supplied text distinct.
/// The last of these always starts collapsed (DESIGN.md §5.1).
public struct ApprovalSheetView: View {
    @Bindable public var viewModel: ApprovalInboxViewModel
    public let model: ClearSigningDisplayModel
    public let biometricRecovery: BiometricRecoveryManager
    public let pocketMode: PocketMode

    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var typeSize

    private var terms: GuaranteedConstraintsSection { model.guaranteed }
    private var checks: EstimatedOutcomeSection { model.estimated }
    private var isSwap: Bool {
        if case .exactInputSwap = terms.intent { return true }
        return false
    }

    public var body: some View {
        NavigationStack {
            GeometryReader { proxy in
                // Keep actions inside a single pane, with room to scroll at large text sizes.
                let inlineActions = proxy.postkeyDivision != nil || proxy.size.width >= 600
                    || proxy.size.height < 520 || typeSize.isAccessibilitySize
                AdaptiveColumns {
                    safetyNotices
                    amount
                    recipient
                    termsCard
                } detail: {
                    independentChecks
                    appNote
                    if let error = viewModel.errorMessage {
                        PostkeyBanner(.error, title: "Couldn’t complete the request", message: error)
                    }
                    if inlineActions { actions }
                }
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if !inlineActions {
                        StickyActionBar { actions }
                    }
                }
            }
            .interactiveDismissDisabled(viewModel.isProcessing)
            .navigationTitle(isSwap ? "Review swap" : "Review payment")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }.disabled(viewModel.isProcessing)
                }
            }
        }
    }

    @ViewBuilder
    private var safetyNotices: some View {
        if viewModel.isLocallyFrozen {
            PostkeyBanner(.error, title: "Wallet frozen", message: "This iPhone can’t sign transactions while your wallet is frozen.")
        }
        if biometricRecovery.isSigningBlockedByBiometry {
            PostkeyBanner(.warning, title: biometricRecovery.plainBannerTitle,
                          message: biometricRecovery.plainRecoveryGuidance(for: pocketMode))
        }
        if case .hardBlock(let reasons) = model.policyDecision {
            PostkeyBanner(.error, title: "Postkey blocked this request",
                          message: reasons.map(blockExplanation).joined(separator: "\n"))
        } else if !viewModel.isProcessing, let issue = viewModel.approvalIssue(model) {
            PostkeyBanner(.warning, title: "Approval paused", message: issue)
        }
    }

    // MARK: - Terms decoded from the transaction on this device

    private var amount: some View {
        VStack(spacing: 9) {
            Image(systemName: isSwap ? "arrow.left.arrow.right" : "arrow.up.right")
                .font(.title2.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 54, height: 54)
                .background(PostkeyTheme.ink, in: Circle())
                .accessibilityHidden(true)
            Text(isSwap ? "You swap" : "You send")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(PostkeyTheme.textSecondary)
            Text(verbatim: terms.spendAmountDisplay)
                .font(.system(.largeTitle, design: .default, weight: .semibold).monospacedDigit())
                .foregroundStyle(PostkeyTheme.textPrimary)
                .accessibilityAddTraits(.isHeader)
            if let minimum = terms.minimumReceiveDisplay {
                Text("Receive at least \(minimum)")
                    .font(.title3.weight(.semibold).monospacedDigit())
                    .foregroundStyle(PostkeyTheme.accent)
            }
            Text(verbatim: terms.chainName)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(PostkeyTheme.textSecondary)
        }
        .fixedSize(horizontal: false, vertical: true)
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }

    private var recipient: some View {
        PostkeyCard {
            ViewThatFits(in: .horizontal) {
                HStack {
                    Text("Recipient").font(.headline).fixedSize()
                    Spacer(minLength: 8)
                    trustBadge.fixedSize()
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Recipient").font(.headline)
                    trustBadge
                }
            }
            if checks.antiPoisoningMatch != nil {
                Label("Possible lookalike address", systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline.bold())
                    .foregroundStyle(PostkeyTheme.coral)
            }
            MiddleHighlightAddressView(
                address: terms.recipientAddressChecksummed,
                emphasizeMiddle: terms.recipientTrust == .newRecipient || checks.antiPoisoningMatch != nil
            )
            Divider()
            detail("Maximum fee", terms.maxTotalFeeNativeDisplay)
            if let deadline = terms.onChainDeadline {
                detail("Swap deadline", deadline.formatted(date: .abbreviated, time: .standard))
            }
            detail("Expires", model.expiresAt.formatted(date: .abbreviated, time: .standard))
            detail("Request code", model.requestCode, monospaced: true)
        }
    }

    private var termsCard: some View {
        PostkeyCard(padding: 16) {
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 13) {
                    Text("Postkey read these details from the transaction on your iPhone.")
                        .font(.footnote)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    detail("Action", terms.intent.actionTitle)
                    detail("Asset", terms.spendAssetLabel)
                    if let asset = terms.minimumReceiveAssetLabel { detail("Receive", asset) }
                    if let adapter = terms.swapAdapterLabel { detail("Swap router", adapter) }
                    Divider()
                    // Some bridge versions supply a combined fee in both fields.
                    if terms.l2GasFeeNativeDisplay != terms.maxTotalFeeNativeDisplay || terms.estimatedL1DataFeeWeiAtomic == "0" {
                        detail("Max execution fee", terms.l2GasFeeNativeDisplay)
                    }
                    detail("Estimated data fee", terms.estimatedL1DataFeeNativeDisplay)
                    Divider()
                    detail("Network ID", String(terms.chainId))
                    detail("Transaction number", String(terms.nonce))
                }.padding(.top, 8)
            } label: {
                Label("Transaction details", systemImage: "list.bullet.rectangle")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textPrimary)
            }
            .frame(minHeight: 44)
        }
    }

    @ViewBuilder
    private var trustBadge: some View {
        switch terms.recipientTrust {
        case .ownPocket:
            PostkeyStatusBadge("Your wallet", color: PostkeyTheme.accent)
        case .externalVault(let label):
            PostkeyStatusBadge("Your vault · \(label)", color: PostkeyTheme.accent)
        case .addressBook(let label):
            PostkeyStatusBadge("Contact · \(label)", color: PostkeyTheme.emerald)
        case .knownOutboundHistory:
            PostkeyStatusBadge("Sent here before", color: PostkeyTheme.accent)
        case .newRecipient:
            PostkeyStatusBadge("New recipient", color: PostkeyTheme.amber)
        }
    }

    // MARK: - Estimates and checks are separate from the signed terms

    private var independentChecks: some View {
        PostkeyCard {
            Text("Checks and estimates")
                .font(.title3.bold())
                .accessibilityAddTraits(.isHeader)

            if let match = checks.antiPoisoningMatch {
                PostkeyBanner(
                    .error,
                    title: "Check against \(match.similarLabel)",
                    message: "This address differs from the one in \(match.source). They share \(match.sharedPrefixCount) characters at the start and \(match.sharedSuffixCount) at the end. Reject if you’re unsure."
                )
                Text("Saved address for \(match.similarLabel)")
                    .font(.subheadline.weight(.semibold))
                MiddleHighlightAddressView(address: match.similarAddress, emphasizeMiddle: false)
            }

            ForEach(checks.warnings, id: \.self) { warning in
                let notice = warningNotice(warning)
                PostkeyBanner(notice.style, title: notice.title)
            }

            if !checks.balanceDiffs.isEmpty {
                Text("Estimated balance change")
                    .font(.subheadline.weight(.semibold))
                ForEach(checks.balanceDiffs) { diff in
                    detail(diff.assetSymbol, diff.deltaDisplay,
                           color: diff.isOutflow ? PostkeyTheme.coral : PostkeyTheme.emerald)
                }
                Divider()
            }

            if let amount = checks.estimatedSpendUsd {
                detail("Estimated spend", "$\(amount) USD")
            }
            if let isContract = checks.counterpartyIsContract, checks.simulationBlockHash != nil {
                detail("Contract at recipient address", isContract ? "Detected" : "None detected")
                Text("Postkey checked the recipient through a second network connection.")
                    .font(.footnote)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            if isSwap, let price = checks.independentPriceCheckSummary {
                Text(price)
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            DisclosureGroup("How we checked") {
                VStack(alignment: .leading, spacing: 10) {
                    Text(checks.simulationStatus)
                    if !isSwap, let price = checks.independentPriceCheckSummary {
                        Text(price)
                    }
                    if let hash = checks.simulationBlockHash {
                        Text("Checked block").fontWeight(.medium)
                        Text(verbatim: hash)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 6)
            }
            .font(.subheadline)
            .foregroundStyle(PostkeyTheme.textSecondary)
        }
    }

    private var appNote: some View {
        VStack(alignment: .leading) {
            DisclosureGroup(isExpanded: $viewModel.isUntrustedContextExpanded) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("This text comes from the app. Use the transaction details to check the amount and recipient.")
                    Text(verbatim: model.untrustedContext.sanitizedAgentName)
                        .fontWeight(.medium)
                    if let reason = model.untrustedContext.sanitizedStatedReason, !reason.isEmpty {
                        Text(verbatim: reason)
                    }
                }
                .font(.footnote)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 6)
            } label: {
                Label("Unverified note from the app", systemImage: "text.quote")
                    .font(.subheadline.weight(.medium))
            }
            .frame(minHeight: 44)
            .foregroundStyle(PostkeyTheme.textSecondary)
        }.padding(.horizontal, 8)
    }

    private var actions: some View {
        VStack(spacing: 10) {
            if !model.policyDecision.isBlocked {
                // Refresh at expiration even if the rest of the sheet is idle.
                TimelineView(.explicit([model.expiresAt])) { _ in
                    if Date() >= model.expiresAt && !viewModel.isProcessing {
                        PostkeyBanner(.warning, title: "Request expired", message: "Ask the app for a fresh request.")
                    } else {
                        let method = biometricRecovery.biometryDisplayName
                        PostkeyPrimaryButton(
                            isSwap ? "Swap with \(method)" : "Send with \(method)",
                            icon: method == "Face ID" ? "faceid" : method == "Touch ID" ? "touchid" : "lock.fill",
                            isLoading: viewModel.isProcessing
                        ) {
                            Task { await viewModel.approveSelected() }
                        }
                        .disabled(viewModel.isProcessing || !viewModel.canApprove(model))
                    }
                }
            }
            let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 10))
            layout {
                PostkeySecondaryButton("Reject", foreground: PostkeyTheme.coral) {
                    Task { await viewModel.rejectSelected() }
                }
                PostkeySecondaryButton("Mute app", foreground: PostkeyTheme.textSecondary) {
                    Task { await viewModel.muteSelectedAgent() }
                }
                .accessibilityHint("Moves requests from this app to the muted list.")
            }
            .disabled(viewModel.isProcessing)
        }
    }

    private func detail(_ label: String, _ value: String, color: Color = PostkeyTheme.textPrimary, monospaced: Bool = false) -> some View {
        let name = Text(label).font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
        let content = Text(verbatim: value)
            .font(.system(.subheadline, design: monospaced ? .monospaced : .default, weight: .medium).monospacedDigit())
            .foregroundStyle(color)
        return ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline) {
                name.fixedSize()
                Spacer(minLength: 10)
                content.fixedSize()
            }
            VStack(alignment: .leading, spacing: 3) {
                name
                content
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func warningNotice(_ warning: PolicyWarningCode) -> (style: PostkeyBanner.Style, title: String) {
        switch warning {
        case .poisoningSuspected: (.error, "This address may be an imitation.")
        case .priceSlippageExceeded: (.error, "The swap price falls outside the allowed range.")
        case .homoglyphDetected: (.error, "This name contains lookalike characters.")
        case .newRecipient: (.warning, "First transfer to this address. Confirm it with the recipient.")
        case .unverifiedContract: (.warning, "The recipient is an unverified smart contract.")
        case .priceUnavailable: (.warning, "Postkey couldn’t confirm the price.")
        case .secondaryRpcUnavailable: (.warning, "A second network check was unavailable.")
        case .highFeeRatio: (.warning, "The network fee is unusually high.")
        case .quoteStaleRequoteRequired: (.warning, "Ask the app for a new quote.")
        case .selfTransferExternalVault: (.info, "You’re sending to your external vault.")
        case .usdtLegacyZeroReset: (.info, "USDT requires resetting the spending allowance to zero.")
        }
    }

    private func blockExplanation(_ reason: String) -> String {
        switch reason {
        case "PANIC_FREEZE_ACTIVE": "Your wallet is frozen."
        case "AGENT_MUTED": "You muted this app."
        case "AGENT_COOLDOWN_ACTIVE": "This app needs to wait before requesting another transaction."
        case "AGENT_AUTO_SUSPENDED": "Postkey paused this app after repeated rejections."
        case "ROLLING_NATIVE_LIMIT_EXCEEDED": "This would exceed your spending limit for this asset."
        case "ROLLING_USD_LIMIT_EXCEEDED": "This would exceed your spending limit in US dollars."
        case "SINGLE_TX_USD_LIMIT_EXCEEDED": "The amount exceeds your limit for one transaction."
        case "GAS_CEILING_NATIVE_EXCEEDED", "GAS_CEILING_USD_EXCEEDED": "The network fee exceeds your limit."
        case "SWAP_RECIPIENT_NOT_OWN_POCKET": "Swap proceeds must go to your wallet."
        case "SWAP_DEADLINE_EXPIRED": "The swap deadline has passed."
        case "APPROVAL_EXCEEDS_EXACT_INPUT": "The app requested permission to spend more than the swap amount."
        case "ORACLE_SLIPPAGE_HARD_BLOCKED": "The minimum return is too far below the reference price."
        case "UNPRICED_TOKEN_BLOCKED": "Postkey couldn’t confirm this token’s price."
        case "DECODE_REJECTED": "Postkey couldn’t verify the transaction details."
        default: reason
        }
    }
}
