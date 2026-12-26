import SwiftUI
import UIKit

/// Tab 2: Connect AI — First-class MCP link & 1-tap AI Agent connection experience.
///
/// Security invariants preserved 100%:
/// - Operates exclusively via `device-auth` — NEVER touches or unlocks biometric spending keys!
/// - API keys & config snippets are copied strictly via `SensitivePasteboard.copy` (local-only, 2m expiry).
/// - Pending OAuth `/authorize` consents sanitize untrusted names/hosts and hard-block any forbidden scopes.
public struct ConnectAIView: View {
    @Bindable public var viewModel: OAuthConsentViewModel
    public let container: AppContainer

    @State private var copiedMcpUrl: Bool = false
    @State private var copiedApiKey: Bool = false
    @State private var copiedSnippet: Bool = false
    @State private var revealSecretKey: Bool = false
    @State private var showCustomAgentSection: Bool = false

    public var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 18) {
                if let err = viewModel.errorMessage {
                    PostkeyBanner(.error, title: "Couldn't complete request", message: err)
                }

                // 1. Pending OAuth login approvals (always surfaced prominently!)
                if !viewModel.pendingConsents.isEmpty {
                    pendingOAuthConsentsSection
                }

                if !viewModel.isServerPaired {
                    unpairedServerCard
                } else {
                    // 2. MCP Server URL Card
                    mcpLinkCard

                    // 3. Newly Minted Key Setup Card ("Paste into Grok / Claude / CLI")
                    if let secret = viewModel.newlyMintedSecretToken {
                        pasteIntoAgentCard(
                            agentLabel: viewModel.newlyMintedAgentLabel ?? "AI Agent",
                            secretToken: secret
                        )
                    }

                    // 4. 1-Tap "Add AI Agent" Presets
                    addAgentPresetsCard

                    // 5. Connected Agents List (Mute / Revoke)
                    connectedAgentsSection
                }
            }
            .navigationTitle("Connect AI")
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .task {
                await viewModel.refreshTokens()
            }
            .refreshable {
                await viewModel.refreshTokens()
                await container.refreshInboxNow()
            }
        }
    }

    // MARK: - Unpaired State

    private var unpairedServerCard: some View {
        PostkeyCard {
            ZStack {
                Circle()
                    .fill(PostkeyTheme.accent.opacity(0.18))
                    .frame(width: 52, height: 52)
                Image(systemName: "qrcode.viewfinder")
                    .font(.title2)
                    .foregroundStyle(PostkeyTheme.cyan)
            }
            Text("Connect your Postkey server first")
                .font(.title3.bold())
                .foregroundStyle(PostkeyTheme.textPrimary)
            Text("Once you pair this iPhone with your server, you'll get your personal MCP link and 1-tap API keys for Grok, Claude, OpenClaw, and the CLI.")
                .font(.subheadline)
                .foregroundStyle(PostkeyTheme.textSecondary)

            NavigationLink {
                PairingScannerView(viewModel: PairingViewModel(container: container))
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "qrcode")
                    Text("Scan Server Pairing QR")
                        .fontWeight(.semibold)
                }
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .frame(height: 50)
                .background(PostkeyTheme.accent, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - MCP Server Link Card

    private var mcpLinkCard: some View {
        let mcpURL = viewModel.mcpServerURLString ?? ""
        return PostkeyCard(borderColor: PostkeyTheme.cyan.opacity(0.4)) {
            HStack {
                Label("MCP Server Link", systemImage: "link.circle.fill")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                PostkeyStatusBadge("Ready", color: PostkeyTheme.emerald)
            }

            Text("Give this link to Grok, Claude, Cursor, or any MCP-compatible AI app.")
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)

            Text(mcpURL)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(PostkeyTheme.cyan)
                .lineLimit(2)
                .textSelection(.enabled)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 10, style: .continuous))

            PostkeyPrimaryButton(
                copiedMcpUrl ? "Copied MCP Link" : "Copy MCP Link",
                icon: copiedMcpUrl ? "checkmark" : "doc.on.doc",
                tint: copiedMcpUrl ? PostkeyTheme.emerald : PostkeyTheme.accent
            ) {
                UIPasteboard.general.string = mcpURL
                copiedMcpUrl = true
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    copiedMcpUrl = false
                }
            }
        }
    }

    // MARK: - 1-Tap Add AI Agent Presets

    private var addAgentPresetsCard: some View {
        PostkeyCard {
            VStack(alignment: .leading, spacing: 4) {
                Text("Add an AI Agent")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Agents can check balances and draft transactions, but can NEVER send funds without your Face ID.")
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(AgentPreset.allCases) { preset in
                    Button {
                        Task { await viewModel.mintPresetAgentToken(preset) }
                    } label: {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Image(systemName: preset.systemImage)
                                    .font(.title3)
                                    .foregroundStyle(PostkeyTheme.cyan)
                                Spacer()
                                Image(systemName: "plus.circle.fill")
                                    .foregroundStyle(PostkeyTheme.accent)
                            }
                            Text(preset.rawValue)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(PostkeyTheme.textPrimary)
                            Text(preset.subtitle)
                                .font(.caption2)
                                .foregroundStyle(PostkeyTheme.textSecondary)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(PostkeyTheme.border, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isBusy)
                }
            }

            DisclosureGroup(isExpanded: $showCustomAgentSection) {
                VStack(alignment: .leading, spacing: 12) {
                    PostkeyInputBox("Custom Agent Name") {
                        TextField("e.g., Trading Assistant", text: $viewModel.newTokenLabel)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }

                    Text("Permissions (read & propose only)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textSecondary)

                    ForEach(AllowedAgentScope.allCases) { scope in
                        Toggle(isOn: Binding(
                            get: { viewModel.selectedNewTokenScopes.contains(scope) },
                            set: { on in
                                if on {
                                    viewModel.selectedNewTokenScopes.insert(scope)
                                } else {
                                    viewModel.selectedNewTokenScopes.remove(scope)
                                }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(scope.humanDescription)
                                    .font(.caption)
                                    .foregroundStyle(PostkeyTheme.textPrimary)
                                Text(scope.rawValue)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(PostkeyTheme.textMuted)
                            }
                        }
                        .tint(PostkeyTheme.accent)
                    }

                    PostkeySecondaryButton("Create Custom Agent Key", icon: "key.fill", foreground: PostkeyTheme.cyan) {
                        Task { await viewModel.mintStaticBearerToken() }
                    }
                    .disabled(viewModel.isBusy)
                }
                .padding(.top, 10)
            } label: {
                Text("Custom name & permissions")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
    }

    // MARK: - Paste into Grok / Claude / CLI Card

    private func pasteIntoAgentCard(agentLabel: String, secretToken: String) -> some View {
        let masked = secretToken.count > 10
            ? "\(secretToken.prefix(6))••••••••••••\(secretToken.suffix(4))"
            : "••••••••••••"
        let snippet = viewModel.readyToUseConfigSnippet(agentLabel: agentLabel, token: secretToken)

        return PostkeyCard(
            background: PostkeyTheme.emerald.opacity(0.08),
            borderColor: PostkeyTheme.emerald.opacity(0.55)
        ) {
            HStack {
                Label("Paste into \(agentLabel)", systemImage: "checkmark.seal.fill")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.emerald)
                Spacer()
                Button("Done") {
                    revealSecretKey = false
                    viewModel.clearNewlyMintedToken()
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(PostkeyTheme.textSecondary)
            }

            Text(
                agentLabel == AgentPreset.cli.rawValue
                    ? "1) Copy the CLI command and run it in Terminal. 2) Copy the API key and paste it when `postkey login` prompts you. Copied keys clear automatically after 2 minutes."
                    : "Save this API key now — for security it's shown only once. Copied keys stay on this iPhone and auto-clear from clipboard after 2 minutes."
            )
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)

            HStack {
                Text(revealSecretKey ? secretToken : masked)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                    .lineLimit(2)
                Spacer()
                Button {
                    revealSecretKey.toggle()
                } label: {
                    Image(systemName: revealSecretKey ? "eye.slash" : "eye")
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
                .buttonStyle(.plain)
            }
            .padding(12)
            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 10, style: .continuous))

            HStack(spacing: 10) {
                PostkeySecondaryButton(
                    copiedApiKey ? "Key Copied (2m)" : "Copy API Key",
                    icon: copiedApiKey ? "checkmark" : "key.fill",
                    foreground: copiedApiKey ? PostkeyTheme.emerald : PostkeyTheme.cyan
                ) {
                    SensitivePasteboard.copy(secretToken, ttlSeconds: 120)
                    copiedApiKey = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedApiKey = false
                    }
                }

                PostkeySecondaryButton(
                    copiedSnippet ? "Config Copied" : (agentLabel == AgentPreset.cli.rawValue ? "Copy CLI Login" : "Copy MCP Config"),
                    icon: copiedSnippet ? "checkmark" : "curlybraces",
                    foreground: copiedSnippet ? PostkeyTheme.emerald : PostkeyTheme.textPrimary
                ) {
                    SensitivePasteboard.copy(snippet, ttlSeconds: 120)
                    copiedSnippet = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedSnippet = false
                    }
                }
            }
        }
    }

    // MARK: - Pending OAuth Consents

    private var pendingOAuthConsentsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Approve AI Login")
                .font(.headline)
                .foregroundStyle(PostkeyTheme.textPrimary)

            ForEach(viewModel.pendingConsents) { consent in
                consentCard(consent)
            }
        }
    }

    private func consentCard(_ consent: PendingOAuthConsentDTO) -> some View {
        let forbidden = AllowedAgentScope.forbiddenScopes(in: consent.scopes)
        let safeClientName = AntiPoisoningAnalyzer.sanitizeUntrustedText(consent.clientName, maxLength: 80)
        let safeRedirectHost = AntiPoisoningAnalyzer.sanitizeUntrustedText(consent.redirectHost, maxLength: 120)

        return PostkeyCard(borderColor: forbidden.isEmpty ? PostkeyTheme.amber.opacity(0.6) : PostkeyTheme.coral) {
            HStack {
                Text(safeClientName)
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                PostkeyStatusBadge("Login Request", color: PostkeyTheme.amber)
            }

            Text("Redirect host: \(safeRedirectHost)")
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)

            if let code = consent.verificationCode {
                HStack {
                    Text("Code:")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    Text(AntiPoisoningAnalyzer.sanitizeUntrustedText(code, maxLength: 32))
                        .font(.system(.subheadline, design: .monospaced).bold())
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                ForEach(consent.scopes, id: \.self) { scope in
                    HStack(spacing: 6) {
                        Image(systemName: AllowedAgentScope.isAllowed(scope) ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(AllowedAgentScope.isAllowed(scope) ? PostkeyTheme.emerald : PostkeyTheme.coral)
                        Text(AllowedAgentScope(rawValue: scope)?.humanDescription ?? scope)
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }
                }
            }

            if !forbidden.isEmpty {
                PostkeyBanner(.error, title: "Unsafe permissions requested", message: "Approval is disabled because this app requested signing or admin access.")
            }

            HStack(spacing: 10) {
                if forbidden.isEmpty {
                    PostkeyPrimaryButton("Approve Access", tint: PostkeyTheme.emerald) {
                        Task { await viewModel.decideConsent(consent, approve: true) }
                    }
                }
                PostkeySecondaryButton("Deny", foreground: PostkeyTheme.coral) {
                    Task { await viewModel.decideConsent(consent, approve: false) }
                }
            }
            .disabled(viewModel.isBusy)
        }
    }

    // MARK: - Connected Agents List

    private var connectedAgentsSection: some View {
        let activeAgents = viewModel.activeConnectedAgents
        return VStack(alignment: .leading, spacing: 10) {
            Text("Connected Agents (\(activeAgents.count))")
                .font(.headline)
                .foregroundStyle(PostkeyTheme.textPrimary)

            if activeAgents.isEmpty {
                PostkeyCard {
                    Text("No active agents yet. Tap any preset above to generate an API key.")
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            } else {
                ForEach(activeAgents) { token in
                    let muteClientId = token.effectiveClientId
                    let isMuted = container.policyStore.isAgentMuted(muteClientId)
                    PostkeyCard {
                        HStack {
                            Text(token.label)
                                .font(.headline)
                                .foregroundStyle(PostkeyTheme.textPrimary)
                            Spacer()
                            if isMuted {
                                PostkeyStatusBadge("Muted", color: PostkeyTheme.amber)
                            } else {
                                PostkeyStatusBadge("Active", color: PostkeyTheme.emerald)
                            }
                        }

                        Text("Can view balances & propose transfers · Cannot sign")
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)

                        HStack(spacing: 10) {
                            PostkeySecondaryButton(
                                isMuted ? "Unmute" : "Mute",
                                icon: isMuted ? "bell" : "bell.slash"
                            ) {
                                Task { await viewModel.toggleAgentMute(clientId: muteClientId) }
                            }

                            PostkeySecondaryButton(
                                "Revoke",
                                icon: "trash",
                                foreground: PostkeyTheme.coral
                            ) {
                                Task { await viewModel.revokeToken(token) }
                            }
                        }
                    }
                }
            }
        }
    }
}
