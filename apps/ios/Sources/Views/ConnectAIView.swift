import SwiftUI
import UIKit

public struct ConnectAIView: View {
    @Bindable public var viewModel: OAuthConsentViewModel
    public let container: AppContainer

    @State private var scanning = false
    @State private var changingWallet = false
    @State private var revoke: ScopedBearerTokenInfo?
    @Environment(\.scenePhase) private var phase
    @Environment(\.postkeyTab) private var tab
    @Environment(\.ledgerProfile) private var profile

    private var showingApps: Bool {
        phase == .active && tab.wrappedValue == .connectAI && !scanning && viewModel.isServerPaired
    }

    private var walletAddress: String? { container.policyStore.pocketConfig?.pocketAddress }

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
                    connect
                } else if let request = singleRequest {
                    AppAccessIdentity(request: request, walletAddress: walletAddress)
                } else {
                    ForEach(viewModel.pendingConsents) { request in
                        AppAccessIdentity(request: request, walletAddress: walletAddress)
                        consentActions(request)
                        Divider()
                    }
                }
            } detail: {
                if let request = singleRequest {
                    consentActions(request)
                }
                if !viewModel.activeConnectedAgents.isEmpty {
                    connected(viewModel.activeConnectedAgents)
                } else if viewModel.pendingConsents.isEmpty {
                    ConnectionGuide(link: viewModel.mcpServerURLString)
                }
                if viewModel.isServerPaired {
                    NavigationLink { KeySetup(viewModel: viewModel, walletAddress: walletAddress) } label: {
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
            .toolbar {
                if profile != nil {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Change wallet") { changingWallet = true }
                            .font(.subheadline.weight(.semibold))
                            .disabled(viewModel.isBusy || container.isProcessingApproval)
                            .accessibilityHint("Existing connections stay with their original wallet.")
                    }
                }
            }
            .sheet(isPresented: $changingWallet) { WalletSwitcherView() }
            .navigationDestination(isPresented: $scanning) {
                PairingScannerView(viewModel: PairingViewModel(container: container, consents: viewModel))
            }
            .refreshable { await refresh() }
            .task(id: showingApps) {
                guard showingApps else { return }
                await refresh()
                // Some browsers suspend the exchange until their tab is
                // foregrounded. Keep checking while Apps is visible.
                while !Task.isCancelled, showingApps {
                    do { try await Task.sleep(for: .seconds(25)) } catch { return }
                    guard showingApps else { return }
                    await viewModel.refreshTokens()
                }
            }
            .task(id: showingApps ? viewModel.connectionMessage : nil) {
                guard showingApps, viewModel.connectionMessage != nil else { return }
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

    private var connect: some View {
        VStack(alignment: .leading, spacing: 18) {
            if viewModel.activeConnectedAgents.isEmpty {
                ConnectionIllustration()
                PostkeyHeading("Connect an app", subtitle: "Review what an app can do. You’ll still approve every payment.")
            }
            if let walletAddress {
                PostkeyCard(padding: 16) {
                    AppWalletAddress(address: walletAddress)
                    if profile != nil {
                        Text("If you switch wallets, Grok Bot keeps using the original wallet until you reconnect in Grok.")
                            .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                            .lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            PostkeyPrimaryButton("Scan QR code", icon: "qrcode.viewfinder") { scanning = true }
                .accessibilityHint("Scan the code in your browser or choose a screenshot.")
            if !viewModel.activeConnectedAgents.isEmpty {
                DisclosureGroup {
                    ConnectionGuide(link: viewModel.mcpServerURLString).padding(.top, 8)
                } label: {
                    Label("Set up another app", systemImage: "plus.circle")
                        .font(.headline).frame(minHeight: 44)
                }
            }
        }
    }

    private func safe(_ value: String) -> String {
        AntiPoisoningAnalyzer.sanitizeUntrustedText(value, maxLength: 255)
    }

    private var singleRequest: PendingOAuthConsentDTO? {
        viewModel.pendingConsents.count == 1 ? viewModel.pendingConsents.first : nil
    }

    private func consentActions(_ request: PendingOAuthConsentDTO) -> some View {
        return VStack(alignment: .leading, spacing: 18) {
            AppPermissionList(scopes: request.scopes)
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if Int64(context.date.timeIntervalSince1970) >= request.expiresAt {
                    PostkeyBanner(.warning, title: "Request expired", message: "Start a new connection in your app.")
                    PostkeySecondaryButton("Scan a new code", icon: "qrcode.viewfinder") { scanning = true }
                } else {
                    VStack(spacing: 12) {
                        if let reason = OAuthConsentViewModel.approvalIssue(request, now: context.date) {
                            PostkeyBanner(.error, title: "Can’t allow access", message: reason)
                        } else {
                            RequestExpiryLabel(expires: request.expiresAt, now: context.date)
                            PostkeyPrimaryButton("Allow access", icon: "link") {
                                Task { await viewModel.decideConsent(request, approve: true) }
                            }
                        }
                        PostkeySecondaryButton("Deny access", foreground: PostkeyTheme.coral) {
                            Task { await viewModel.decideConsent(request, approve: false) }
                        }
                    }
                }
            }
        }.disabled(viewModel.isBusy)
    }

    private func connected(_ tokens: [ScopedBearerTokenInfo]) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Connected apps").font(.title2.weight(.semibold)).tracking(-0.5)
                .accessibilityAddTraits(.isHeader)
            PostkeyCard(padding: 16) {
                ForEach(tokens) { token in
                    if token.id != tokens.first?.id { Divider() }
                    access(token)
                }
            }
        }
    }

    private func access(_ token: ScopedBearerTokenInfo) -> some View {
        let muted = container.policyStore.isAgentMuted(token.effectiveClientId)
        return DisclosureGroup {
            VStack(alignment: .leading, spacing: 14) {
                Divider()
                AppPermissionList(scopes: token.scopes, reviewing: false)
                PostkeySecondaryButton(muted ? "Unmute requests" : "Mute requests", icon: muted ? "bell" : "bell.slash") {
                    Task { await viewModel.toggleAgentMute(clientId: token.effectiveClientId) }
                }
                Button("Revoke access", role: .destructive) { revoke = token }
                    .font(.body.weight(.medium)).frame(maxWidth: .infinity, minHeight: 44)
            }.padding(.top, 10).disabled(viewModel.isBusy)
        } label: {
            HStack(spacing: 14) {
                Image(systemName: token.tokenType == "static" ? "key.fill" : "square.stack.3d.up.fill")
                    .font(.title3.weight(.medium)).foregroundStyle(PostkeyTheme.textPrimary)
                    .frame(width: 44, height: 44)
                    .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: safe(token.label)).font(.headline).foregroundStyle(PostkeyTheme.textPrimary)
                    if muted {
                        Label("Muted", systemImage: "bell.slash").font(.subheadline).foregroundStyle(PostkeyTheme.amber)
                    } else {
                        Text("Added \(Date(timeIntervalSince1970: TimeInterval(token.createdAt)), style: .date)")
                            .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                    }
                }
            }.frame(minHeight: 46).contentShape(Rectangle())
        }
    }
}

private struct ConnectionGuide: View {
    let link: String?
    @State private var app = App.grok
    @State private var copied = false

    private enum App: String, CaseIterable {
        case grok = "Grok Bot"
        case claude = "Claude"
        case other = "Another app"

        var instructions: String {
            switch self {
            case .grok: "In Grok Bot, add Postkey as an MCP server. Paste the link, then select Authorize to get your QR code."
            case .claude: "In Claude, add a custom connector called Postkey. Paste the link and connect to get your QR code."
            case .other: "Add Postkey as a remote MCP server. Paste the link and connect to get your QR code."
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Need a QR code?").font(.title3.weight(.semibold)).tracking(-0.4)
                .accessibilityAddTraits(.isHeader)
            PostkeyCard {
                Menu {
                    Picker("Choose an app", selection: $app) {
                        ForEach(App.allCases, id: \.self) { item in Text(item.rawValue).tag(item) }
                    }
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: app == .grok ? "sparkles" : app == .claude ? "message" : "square.grid.2x2")
                            .foregroundStyle(PostkeyTheme.accent)
                        Text(app.rawValue).foregroundStyle(PostkeyTheme.textPrimary)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.up.chevron.down").font(.subheadline.weight(.semibold))
                    }.font(.headline).frame(minHeight: 44).contentShape(Rectangle())
                }
                .accessibilityHint("Choose an app for setup instructions.")
                Text(app.instructions).font(.subheadline).lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                Divider()
                if let link {
                    Button {
                        UIPasteboard.general.string = link
                        copied = true
                    } label: {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(copied ? "Link copied" : "Copy MCP link").font(.subheadline.weight(.semibold))
                                Text(verbatim: link).font(.caption.monospaced()).foregroundStyle(PostkeyTheme.textSecondary)
                                    .multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 0)
                            Image(systemName: copied ? "checkmark" : "doc.on.doc").font(.body.weight(.medium))
                                .accessibilityHidden(true)
                        }.frame(minHeight: 44).contentShape(Rectangle())
                    }
                    .buttonStyle(PostkeyPressStyle())
                    .foregroundStyle(PostkeyTheme.accent)
                    .accessibilityLabel(copied ? "Link copied" : "Copy MCP link")
                    .accessibilityValue(link)
                    .sensoryFeedback(.success, trigger: copied) { _, value in value }
                    .task(id: copied) {
                        guard copied else { return }
                        do { try await Task.sleep(for: .seconds(3)) } catch { return }
                        copied = false
                    }
                } else {
                    Text("Use the Postkey link ending in /mcp from your setup.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
        }
    }
}

// A generic app symbol keeps the setup illustration independent of account data.
private struct ConnectionIllustration: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var joined = false

    var body: some View {
        HStack(spacing: 4) {
            PostkeyMark().foregroundStyle(.white).padding(14).frame(width: 68, height: 68)
                .background(PostkeyTheme.ink, in: tile)
                .overlay(tile.strokeBorder(.white.opacity(0.16), lineWidth: 1))
                .rotationEffect(.degrees(joined ? -9 : -15))
            ZStack {
                Capsule().fill(PostkeyTheme.flame.opacity(0.4)).frame(height: 2)
                Image(systemName: "link").font(.system(size: 17, weight: .bold))
                    .foregroundStyle(PostkeyTheme.accent).frame(width: 36, height: 36)
                    .background(PostkeyTheme.canvas, in: Circle())
            }.frame(maxWidth: 80)
            Image(systemName: "sparkles").font(.system(size: 30, weight: .medium))
                .foregroundStyle(PostkeyTheme.ink).frame(width: 68, height: 68)
                .background(PostkeyTheme.flame.gradient, in: tile)
                .rotationEffect(.degrees(joined ? 9 : 15))
        }
        .frame(maxWidth: .infinity).frame(height: 96)
        .onAppear {
            withAnimation(reduceMotion ? nil : .spring(duration: 0.55, bounce: 0.32)) { joined = true }
        }
        .accessibilityHidden(true)
    }

    private var tile: RoundedRectangle { RoundedRectangle(cornerRadius: 20, style: .continuous) }
}

// Creating a bearer credential always requires an explicit action after reviewing scopes.
private struct KeySetup: View {
    @Bindable var viewModel: OAuthConsentViewModel
    let walletAddress: String?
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
                if let walletAddress { AppWalletAddress(address: walletAddress) }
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
