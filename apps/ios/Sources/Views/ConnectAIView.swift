import SwiftUI
import UIKit

public struct ConnectAIView: View {
    @Bindable public var viewModel: OAuthConsentViewModel
    public let container: AppContainer

    @State private var app = AppChoice.grok
    @State private var copied = false
    @State private var scanning = false
    @State private var revoke: ScopedBearerTokenInfo?
    @Environment(\.scenePhase) private var phase

    private enum AppChoice: String, CaseIterable {
        case grok = "Grok Bot"
        case claude = "Claude"
        case other = "Another app"

        var instructions: String {
            switch self {
            case .grok: "Add the link to Grok Bot as an MCP server. Open Postkey in Grok Bot and tap Authorize."
            case .claude: "In Claude, add a custom connector named Postkey. Paste the link and connect."
            case .other: "Add the link as a remote MCP server in your app and connect."
            }
        }
    }

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                if let error = viewModel.errorMessage {
                    PostkeyBanner(.error, title: "Couldn’t update apps", message: error)
                }
                if let message = viewModel.connectionMessage {
                    PostkeyBanner(.info, title: message)
                }
                if viewModel.pendingConsents.isEmpty {
                    if viewModel.activeConnectedAgents.isEmpty {
                        connection
                    } else {
                        scanButton
                        DisclosureGroup {
                            connectionDetails
                                .padding(.top, 12)
                        } label: {
                            Label("Add another app", systemImage: "plus.circle")
                                .font(.headline).frame(minHeight: 44)
                        }
                    }
                } else {
                    ForEach(viewModel.pendingConsents) { consent($0) }
                }
            } detail: {
                if !viewModel.activeConnectedAgents.isEmpty {
                    Text("Connected apps").font(.title2.bold()).accessibilityAddTraits(.isHeader)
                    ForEach(viewModel.activeConnectedAgents) { access($0) }
                } else if viewModel.pendingConsents.isEmpty {
                    HStack(alignment: .top, spacing: 13) {
                        PostkeyIcon("hand.raised.fill")
                        VStack(alignment: .leading, spacing: 5) {
                            Text("You approve every payment").font(.headline)
                            Text("An app can only use the permissions you allow. You can disconnect it here at any time.")
                                .foregroundStyle(PostkeyTheme.textSecondary).font(.subheadline)
                        }
                    }.padding(.vertical, 6)
                }
                if viewModel.isServerPaired {
                    NavigationLink { KeySetup(viewModel: viewModel) } label: {
                        HStack {
                            Label("Advanced · API keys", systemImage: "key")
                            Spacer()
                            Image(systemName: "chevron.right").font(.caption)
                        }
                        .foregroundStyle(PostkeyTheme.textSecondary)
                        .font(.subheadline.weight(.medium)).frame(minHeight: 44).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }
            .navigationTitle("Apps")
            .navigationDestination(isPresented: $scanning) {
                PairingScannerView(viewModel: PairingViewModel(container: container))
            }
            .refreshable { await refresh() }
            .task(id: phase) {
                if phase == .active { await refresh() }
            }
            .task(id: scanning) {
                // The browser completes the exchange asynchronously after the phone finishes.
                if scanning { return }
                await refreshAfterApproval()
            }
            .task(id: viewModel.connectionMessage) {
                guard viewModel.connectionMessage != nil else { return }
                await refreshAfterApproval()
                if !Task.isCancelled { viewModel.clearConnectionMessage() }
            }
            .confirmationDialog("Disconnect this app?", isPresented: Binding(
                get: { revoke != nil }, set: { if !$0 { revoke = nil } }
            ), titleVisibility: .visible, presenting: revoke) { token in
                Button("Revoke access", role: .destructive) { Task { await viewModel.revokeToken(token) } }
                Button("Cancel", role: .cancel) {}
            } message: { token in
                Text("This revokes the selected access for \(safe(token.label)).")
            }
        }
    }

    private func refresh() async {
        guard viewModel.isServerPaired else { return }
        await container.refreshInboxNow()
        await viewModel.refreshTokens()
    }

    private func refreshAfterApproval() async {
        guard viewModel.isServerPaired else { return }
        let existing = Set(viewModel.activeConnectedAgents.map(\.id))
        for _ in 0..<3 {
            do { try await Task.sleep(for: .seconds(4)) } catch { return }
            guard phase == .active else { return }
            await viewModel.refreshTokens()
            if viewModel.activeConnectedAgents.contains(where: { !existing.contains($0.id) }) { return }
        }
    }

    private var scanButton: some View {
        PostkeyPrimaryButton("Scan QR code", icon: "qrcode.viewfinder") { scanning = true }
            .accessibilityHint("Scan the code from the app connection page.")
    }

    private var connection: some View {
        VStack(alignment: .leading, spacing: 16) {
            PostkeyHeading("Connect an app", subtitle: "If you see a QR code in your browser, scan it here.")
            scanButton
            connectionDetails
        }
    }

    private var connectionDetails: some View {
        PostkeyCard {
            Menu {
                Picker("App", selection: $app) {
                    ForEach(AppChoice.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
            } label: {
                HStack(spacing: 12) {
                    PostkeyIcon("link")
                    VStack(alignment: .leading, spacing: 2) {
                        Text("How to connect").font(.caption).foregroundStyle(PostkeyTheme.textSecondary)
                        Text(app.rawValue).font(.headline).foregroundStyle(PostkeyTheme.textPrimary)
                    }
                    Spacer()
                    Image(systemName: "chevron.up.chevron.down").font(.subheadline.weight(.semibold))
                }.frame(minHeight: 44).contentShape(Rectangle())
            }.accessibilityHint("Choose an app for instructions.")
            Divider()
            if let link = viewModel.mcpServerURLString {
                Text(app.instructions).font(.subheadline).lineSpacing(2)
                Text(link).font(.footnote.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                PostkeySecondaryButton(copied ? "Link copied" : "Copy MCP link", icon: copied ? "checkmark" : "doc.on.doc") {
                    UIPasteboard.general.string = link
                    copied = true
                }
                .sensoryFeedback(.success, trigger: copied) { _, value in value }
                .task(id: copied) {
                    guard copied else { return }
                    do { try await Task.sleep(for: .seconds(3)) } catch { return }
                    copied = false
                }
            } else {
                Text("Use your Postkey link ending in /mcp to add a remote connector in \(app == .other ? "your app" : app.rawValue). Open the connection page.")
                    .font(.subheadline).lineSpacing(2)
            }
            Text("Scan the QR code on that page. Check that the six digits match and review what the app can do.")
                .font(.subheadline).lineSpacing(2)
        }
    }

    private func safe(_ value: String) -> String {
        AntiPoisoningAnalyzer.sanitizeUntrustedText(value, maxLength: 255)
    }

    private func permissions(_ scopes: [String]) -> some View {
        ForEach(scopes.indices, id: \.self) { index in
            let scope = scopes[index]
            let allowed = AllowedAgentScope(rawValue: scope)
            Label(allowed?.humanDescription ?? safe(scope), systemImage: allowed == nil ? "xmark.octagon" : "checkmark")
                .font(.subheadline).foregroundStyle(allowed == nil ? PostkeyTheme.coral : PostkeyTheme.textSecondary)
        }
    }

    private func consent(_ request: PendingOAuthConsentDTO) -> some View {
        let blocked = request.scopes.isEmpty || !AllowedAgentScope.forbiddenScopes(in: request.scopes).isEmpty
        return PostkeyCard {
            PostkeyStatusBadge("Access request", color: PostkeyTheme.amber)
            if request.isGrokBot {
                Text("Grok Bot").font(.title.bold())
                Text("Registered as \(safe(request.clientName))").foregroundStyle(PostkeyTheme.textSecondary)
            } else {
                Text(safe(request.clientName)).font(.title.bold())
            }
            Text("Returns to \(safe(request.redirectHost))").font(.body.monospaced())
            if let code = request.verificationCode {
                Text(safe(code)).font(.title.monospaced().bold()).tracking(2)
                    .frame(maxWidth: .infinity).padding(.vertical)
                    .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 16))
            }
            Text("Only continue if you started this connection, recognize the address and see the same details in your browser.")
                .font(.subheadline.weight(.medium))
            Divider()
            Text("Requested access").font(.headline)
            permissions(request.scopes)
            if blocked {
                PostkeyBanner(.error, title: "Unsupported permissions", message: "This request can’t be approved.")
            } else {
                Text("You’ll review payments separately.").font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                TimelineView(.explicit([Date(timeIntervalSince1970: TimeInterval(request.expiresAt))])) { _ in
                    if Int64(Date().timeIntervalSince1970) >= request.expiresAt {
                        PostkeyBanner(.warning, title: "This request expired", message: "Start again from the app you want to connect.")
                    } else {
                        PostkeyPrimaryButton("Allow access", icon: "link") {
                            Task { await viewModel.decideConsent(request, approve: true) }
                        }
                    }
                }
            }
            PostkeySecondaryButton("Deny", foreground: PostkeyTheme.coral) {
                Task { await viewModel.decideConsent(request, approve: false) }
            }
        }.disabled(viewModel.isBusy)
    }

    private func access(_ token: ScopedBearerTokenInfo) -> some View {
        let muted = container.policyStore.isAgentMuted(token.effectiveClientId)
        return PostkeyCard {
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 14) {
                    Divider()
                    Text("Allowed actions").font(.subheadline.bold())
                    permissions(token.scopes)
                    PostkeySecondaryButton(muted ? "Unmute requests" : "Mute requests", icon: muted ? "bell" : "bell.slash") {
                        Task { await viewModel.toggleAgentMute(clientId: token.effectiveClientId) }
                    }
                    Button("Revoke access", role: .destructive) { revoke = token }
                        .font(.subheadline.weight(.medium)).frame(maxWidth: .infinity, minHeight: 44)
                }.padding(.top, 4)
            } label: {
                HStack(spacing: 12) {
                    PostkeyIcon(token.tokenType == "static" ? "key" : "square.grid.2x2.fill")
                    VStack(alignment: .leading, spacing: 4) {
                        Text(safe(token.label)).font(.headline)
                        if muted {
                            PostkeyStatusBadge("Muted", color: PostkeyTheme.amber)
                        } else {
                            Text("Added \(Date(timeIntervalSince1970: TimeInterval(token.createdAt)), style: .date)")
                                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                        }
                    }
                }.frame(minHeight: 44).contentShape(Rectangle())
            }
        }
    }
}

// Creating a bearer credential always requires an explicit action after reviewing scopes.
private struct KeySetup: View {
    @Bindable var viewModel: OAuthConsentViewModel
    @State private var showKey = false
    @State private var copied: String?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase

    var body: some View {
        AdaptiveColumns {
            if let error = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn’t complete the request", message: error)
            }
            if viewModel.newlyMintedSecretToken == nil {
                PostkeyHeading("Create an API key", subtitle: "Only use a key for a tool that requires one. Anyone with the key gets the permissions you select.")
                PostkeyCard {
                    Menu("Start with a preset") {
                        ForEach(AgentPreset.allCases) { preset in
                            Button(preset.rawValue) { viewModel.newTokenLabel = preset.rawValue }
                        }
                    }.frame(minHeight: 44)
                    PostkeyInputBox("Name") {
                        TextField("e.g. My assistant", text: $viewModel.newTokenLabel)
                    }
                }
            } else {
                PostkeyHeading("Save this key now", subtitle: "You can’t view it again after leaving. Copied keys and configurations stay on this phone for two minutes.")
                Text("Only enter the key in your tool’s private settings or login prompt. Keep it out of chat.")
            }
        } detail: {
            if let key = viewModel.newlyMintedSecretToken {
                keyCard(key, label: viewModel.newlyMintedAgentLabel ?? "App")
            } else {
                PostkeyCard {
                    Text("Permissions").font(.headline)
                    ForEach(AllowedAgentScope.allCases) { scope in
                        Toggle(scope.humanDescription, isOn: Binding(
                            get: { viewModel.selectedNewTokenScopes.contains(scope) },
                            set: { if $0 { viewModel.selectedNewTokenScopes.insert(scope) }
                                   else { viewModel.selectedNewTokenScopes.remove(scope) } }
                        )).font(.subheadline)
                    }
                    PostkeyPrimaryButton("Create key", icon: "key", isLoading: viewModel.isBusy) {
                        Task { await viewModel.mintStaticBearerToken() }
                    }
                }.disabled(viewModel.isBusy)
            }
        }
        .navigationTitle("API keys").navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(viewModel.isBusy)
        .onChange(of: phase) { if phase != .active { showKey = false } }
        .onDisappear { viewModel.clearNewlyMintedToken() }
    }

    private func keyCard(_ key: String, label: String) -> some View {
        let cli = label == AgentPreset.cli.rawValue
        return PostkeyCard {
            Text(label).font(.headline)
            if cli { Text("Run the login command in Terminal, then enter your key when prompted.").font(.subheadline) }
            Text(showKey ? key : "••••••••••••••••").font(.body.monospaced()).privacySensitive()
            Button(showKey ? "Hide key" : "Reveal key") { showKey.toggle() }.frame(minHeight: 44)
            copyButton("Copy key", value: key)
            copyButton(cli ? "Copy login command" : "Copy MCP configuration",
                       value: viewModel.readyToUseConfigSnippet(agentLabel: label, token: key))
            PostkeyPrimaryButton("Done") { dismiss() }
        }.disabled(viewModel.isBusy)
    }

    private func copyButton(_ title: String, value: String) -> some View {
        PostkeySecondaryButton(copied == title ? "Copied" : title, icon: "doc.on.doc") {
            SensitivePasteboard.copy(value)
            copied = title
        }
        .task(id: copied) {
            guard copied == title else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            copied = nil
        }
    }
}
