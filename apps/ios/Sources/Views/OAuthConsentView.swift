import SwiftUI

/// OAuth 2.1 Agent Consent, Scoped Bearer Token Management & Per-Agent Local Mute.
/// Operates exclusively via `device-auth` — never touches spending keys!
public struct OAuthConsentView: View {
    @Bindable public var viewModel: OAuthConsentViewModel
    public let container: AppContainer

    public var body: some View {
        NavigationStack {
            List {
                if let err = viewModel.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Pending OAuth /authorize Requests (\(viewModel.pendingConsents.count))") {
                    if viewModel.pendingConsents.isEmpty {
                        Text("No pending MCP OAuth agent login requests.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.pendingConsents) { consent in
                            consentCard(consent)
                        }
                    }
                }

                Section("Mint Headless Scoped Bearer Token (CLI / Bots)") {
                    TextField("Agent / CLI Label (e.g., OpenClaw, postkey-cli)", text: $viewModel.newTokenLabel)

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
                            VStack(alignment: .leading) {
                                Text(scope.rawValue)
                                    .font(.system(.caption, design: .monospaced).bold())
                                Text(scope.humanDescription)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    Button("Mint Bounded Bearer Token") {
                        Task { await viewModel.mintStaticBearerToken() }
                    }
                    .disabled(viewModel.isBusy)

                    if let secret = viewModel.newlyMintedSecretToken {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("One-Time Token (copy into OS keychain via `postkey login`):")
                                .font(.caption.bold())
                            Text(secret)
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                            Button("Copy Token (Local-Only, Expires 2m)") {
                                UIPasteboard.general.setItems(
                                    [[UIPasteboard.typeAutomatic: secret]],
                                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)]
                                )
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                Section("Active Agents & Local Mute") {
                    if viewModel.tokens.isEmpty {
                        Text("No active static bearer tokens.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.tokens) { token in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(token.label)
                                        .font(.headline)
                                    Spacer()
                                    if container.policyStore.isAgentMuted(token.tokenId) {
                                        Text("MUTED")
                                            .font(.caption2.bold())
                                            .foregroundStyle(.orange)
                                    }
                                }
                                Text("Scopes: \(token.scopes.joined(separator: ", "))")
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                HStack {
                                    Button(container.policyStore.isAgentMuted(token.tokenId) ? "Unmute Locally" : "Mute Agent") {
                                        Task { await viewModel.toggleAgentMute(clientId: token.tokenId) }
                                    }
                                    .buttonStyle(.bordered)

                                    Spacer()

                                    Button("Revoke Token", role: .destructive) {
                                        Task { await viewModel.revokeToken(token) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .navigationTitle("Agents & OAuth")
            .task {
                await viewModel.refreshTokens()
            }
            .refreshable {
                await viewModel.refreshTokens()
                await container.refreshInboxNow()
            }
        }
    }

    private func consentCard(_ consent: PendingOAuthConsentDTO) -> some View {
        let forbidden = AllowedAgentScope.forbiddenScopes(in: consent.scopes)
        let safeClientName = AntiPoisoningAnalyzer.sanitizeUntrustedText(consent.clientName, maxLength: 80)
        let safeRedirectHost = AntiPoisoningAnalyzer.sanitizeUntrustedText(consent.redirectHost, maxLength: 120)
        let safeClientId = AntiPoisoningAnalyzer.sanitizeUntrustedText(consent.clientId, maxLength: 80)
        return VStack(alignment: .leading, spacing: 8) {
            Text(safeClientName)
                .font(.headline)
            Text("Redirect Host: \(safeRedirectHost)")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
            Text("Client ID: \(safeClientId)")
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.secondary)
            if let code = consent.verificationCode {
                Text("Verification Code: \(AntiPoisoningAnalyzer.sanitizeUntrustedText(code, maxLength: 32))")
                    .font(.system(.caption, design: .monospaced).bold())
            }

            VStack(alignment: .leading, spacing: 3) {
                Text("Requested Scopes:")
                    .font(.caption.bold())
                ForEach(consent.scopes, id: \.self) { scope in
                    HStack {
                        Image(systemName: AllowedAgentScope.isAllowed(scope) ? "checkmark.circle" : "xmark.octagon.fill")
                            .foregroundStyle(AllowedAgentScope.isAllowed(scope) ? .green : .red)
                        Text(scope)
                            .font(.system(.caption, design: .monospaced))
                    }
                }
            }

            if !forbidden.isEmpty {
                Text("FORBIDDEN SCOPES DETECTED — Approval disabled.")
                    .font(.caption.bold())
                    .foregroundStyle(.red)
            }

            HStack {
                if forbidden.isEmpty {
                    Button("Approve Consent") {
                        Task { await viewModel.decideConsent(consent, approve: true) }
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button("Deny", role: .destructive) {
                    Task { await viewModel.decideConsent(consent, approve: false) }
                }
                .buttonStyle(.bordered)
            }
            .disabled(viewModel.isBusy)
        }
        .padding(.vertical, 4)
    }
}
