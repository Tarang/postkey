import Foundation
import Observation

// Only public enrollment details are allowed in a distributed build.
enum PostkeyDeployment {
    static var origin: URL? {
        guard let host = Bundle.main.object(forInfoDictionaryKey: "PostkeyHost") as? String,
              !host.isEmpty, let url = URL(string: "https://" + host), url.host == host else { return nil }
        return url
    }

    static var fingerprint: String? {
        guard let pin = Bundle.main.object(forInfoDictionaryKey: "PostkeyWorkerFingerprint") as? String,
              !pin.isEmpty else { return nil }
        return pin
    }
}

public enum AgentPreset: String, CaseIterable, Identifiable, Sendable {
    case grok = "Grok Bot"
    case claude = "Claude"
    case openClaw = "OpenClaw"
    case cli = "Postkey CLI"

    public var id: String { rawValue }

    public var subtitle: String {
        switch self {
        case .grok: return "xAI / MCP client"
        case .claude: return "Claude Desktop / Code"
        case .openClaw: return "Autonomous agent"
        case .cli: return "Terminal & scripts"
        }
    }

    public var systemImage: String {
        switch self {
        case .grok: return "sparkles"
        case .claude: return "bubble.left.and.text.bubble.right.fill"
        case .openClaw: return "cpu.fill"
        case .cli: return "terminal.fill"
        }
    }
}

/// Manages MCP connections, OAuth 2.1 `/authorize` phone-approved agent consents,
/// scoped agent API keys, and per-agent local Mute controls (via `device-auth` ONLY —
/// never unlocks spending keys!).
@MainActor
@Observable
public final class OAuthConsentViewModel {
    public var tokens: [ScopedBearerTokenInfo] = []
    public var newTokenLabel: String = ""
    public var selectedNewTokenScopes: Set<AllowedAgentScope> = Set(AllowedAgentScope.allCases)
    public var newlyMintedSecretToken: String?
    public var newlyMintedAgentLabel: String?
    public var errorMessage: String?
    public var isBusy: Bool = false
    public private(set) var connectionMessage: String?
    private var tokenLoadError: String?
    private var latestTokenLoad: UUID?
    private var decidedUntil: [String: Int64] = [:]

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var pendingConsents: [PendingOAuthConsentDTO] {
        let now = Int64(Date().timeIntervalSince1970)
        return container.inboxService.pendingConsents.filter {
            $0.expiresAt > now && decidedUntil[$0.consentId] == nil
        }
    }

    private func dismissRequest(_ consent: PendingOAuthConsentDTO) {
        // Inbox updates may arrive late, or fail after a successful decision.
        // Keep the decision visible instead of offering the same approval again.
        let now = Int64(Date().timeIntervalSince1970)
        decidedUntil = decidedUntil.filter { $0.value > now }
        decidedUntil[consent.consentId] = consent.expiresAt
    }

    /// Active user-facing connected agents (strictly excludes revoked & internal `oauth_refresh` tokens).
    public var activeConnectedAgents: [ScopedBearerTokenInfo] {
        tokens.filter { $0.isActiveDisplayAgent && ($0.expiresAt ?? .max) > Int64(Date().timeIntervalSince1970) }
    }

    public var isServerPaired: Bool {
        container.policyStore.pairedWorker != nil
    }

    public var mcpServerURLString: String? {
        (container.policyStore.pairedWorker?.workerURL ?? PostkeyDeployment.origin)?
            .appendingPathComponent("mcp").absoluteString
    }

    public var workerBaseURLString: String? {
        container.policyStore.pairedWorker?.workerURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public func readyToUseConfigSnippet(agentLabel: String, token: String) -> String {
        let mcpUrl = mcpServerURLString ?? "https://your-worker.workers.dev/mcp"
        let baseUrl = workerBaseURLString ?? "https://your-worker.workers.dev"
        if agentLabel == AgentPreset.cli.rawValue {
            // NEVER pass secrets via CLI flags (shell history / ps exposure); `postkey login` prompts on stdin!
            return "postkey login --url \(baseUrl)"
        }
        return """
        {
          "mcpServers": {
            "postkey": {
              "url": "\(mcpUrl)",
              "headers": {
                "Authorization": "Bearer \(token)"
              }
            }
          }
        }
        """
    }

    public func clearNewlyMintedToken() {
        newlyMintedSecretToken = nil
        newlyMintedAgentLabel = nil
    }

    public func clearConnectionMessage() {
        connectionMessage = nil
    }

    public func refreshTokens() async {
        let load = UUID()
        latestTokenLoad = load
        guard let worker = container.policyStore.pairedWorker else {
            tokens = []
            return
        }
        do {
            let handle = try container.loadOrInitializeDeviceIdentity()
            let result = try await container.workerClient.listScopedTokens(worker: worker, deviceHandle: handle)
            guard latestTokenLoad == load, container.policyStore.pairedWorker == worker else { return }
            tokens = result
            if errorMessage == tokenLoadError { errorMessage = nil }
            tokenLoadError = nil
        } catch {
            guard !Task.isCancelled, latestTokenLoad == load, container.policyStore.pairedWorker == worker else { return }
            if errorMessage == nil || errorMessage == tokenLoadError {
                tokenLoadError = "Couldn’t refresh connected apps. Check your connection and pull down to retry."
                errorMessage = tokenLoadError
            }
        }
    }

    // The scanner and the Apps tab should present the same decision.
    // Older inbox entries can use a word code. New QR links always have six digits.
    static func approvalIssue(_ consent: PendingOAuthConsentDTO, now: Date = .now) -> String? {
        guard Int64(now.timeIntervalSince1970) < consent.expiresAt else {
            return "This request expired. Start again in your app to get a new code."
        }
        guard !consent.scopes.isEmpty, AllowedAgentScope.forbiddenScopes(in: consent.scopes).isEmpty else {
            return "This app requested permissions Postkey can’t grant."
        }
        if consent.consentId.hasPrefix("lnk_") {
            guard let code = consent.verificationCode, code.utf8.count == 6,
                  code.utf8.allSatisfy({ (48...57).contains($0) }) else {
                return "Couldn’t verify the six digits. Start again in your app."
            }
        }
        guard !consent.clientId.isEmpty, !consent.clientName.isEmpty,
              let uri = URL(string: consent.redirectUri),
              let scheme = uri.scheme?.lowercased(), let host = uri.host?.lowercased(), !host.isEmpty,
              uri.user == nil, uri.password == nil, uri.fragment == nil,
              scheme == "https" || (scheme == "http" && ["127.0.0.1", "localhost", "[::1]", "::1"].contains(host)) else {
            return "Couldn’t verify the return address. Start again in your app."
        }
        return nil
    }

    /// Approves or denies a pending OAuth `/authorize` consent.
    /// Hard-refuses to approve any consent requesting forbidden scopes (sign/approve/policy/register/vault)!
    @discardableResult
    public func decideConsent(_ consent: PendingOAuthConsentDTO, approve: Bool) async -> Bool {
        guard !isBusy, decidedUntil[consent.consentId] == nil else { return false }
        errorMessage = nil
        connectionMessage = nil
        if approve, let issue = Self.approvalIssue(consent) {
            errorMessage = issue
            return false
        }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Scan the QR code in your browser to connect an app first."
            return false
        }

        isBusy = true
        defer { isBusy = false }

        do {
            try await container.workerClient.decideOAuthConsent(
                consentId: consent.consentId,
                approve: approve,
                worker: worker,
                deviceHandle: handle
            )
            guard container.policyStore.pairedWorker == worker else { return false }
            dismissRequest(consent)
            container.authLog.append(
                eventType: approve ? "OAUTH_CONSENT_APPROVED" : "OAUTH_CONSENT_DENIED",
                summary: "\(approve ? "Approved" : "Denied") AI client '\(consent.clientName)' (\(consent.redirectHost))"
            )
            connectionMessage = approve ? "Access allowed. Return to the original browser tab to finish connecting." : "Access denied."
            await container.inboxService.refreshNow(deviceHandle: handle)
            return container.policyStore.pairedWorker == worker
        } catch let WorkerAPIError.httpError(_, code, _) where ["CONSENT_EXPIRED", "CONSENT_ALREADY_DECIDED", "CONSENT_NOT_FOUND"].contains(code ?? "") {
            guard container.policyStore.pairedWorker == worker else { return false }
            dismissRequest(consent)
            errorMessage = "This request has ended. Check Apps or start a new connection."
            return false
        } catch {
            guard container.policyStore.pairedWorker == worker else { return false }
            errorMessage = "Couldn’t confirm your decision. Check your connection and refresh Apps."
            return false
        }
    }

    /// 1-tap preset agent creation with all 6 safe read+propose+cancel permissions (NEVER signing permissions!).
    public func mintPresetAgentToken(_ preset: AgentPreset) async {
        newTokenLabel = preset.rawValue
        selectedNewTokenScopes = Set(AllowedAgentScope.allCases)
        await mintStaticBearerToken()
    }

    public func mintStaticBearerToken() async {
        guard !isBusy else { return }
        errorMessage = nil
        let label = newTokenLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !label.isEmpty else {
            errorMessage = "Enter a name for this AI agent."
            return
        }
        guard !selectedNewTokenScopes.isEmpty else {
            errorMessage = "Select at least one permission."
            return
        }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Scan the QR code in your browser to connect an app first."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let minted = try await container.workerClient.mintScopedToken(
                label: label,
                scopes: Array(selectedNewTokenScopes).sorted { $0.rawValue < $1.rawValue },
                worker: worker,
                deviceHandle: handle
            )
            newlyMintedSecretToken = minted.token
            newlyMintedAgentLabel = label
            newTokenLabel = ""
            container.authLog.append(
                eventType: "BEARER_TOKEN_MINTED",
                summary: "Created API key for '\(label)' (\(minted.tokenId))"
            )
            await refreshTokens()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func revokeToken(_ token: ScopedBearerTokenInfo) async {
        guard !isBusy else { return }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Couldn’t disconnect this app. Check your iPhone connection and try again."
            return
        }
        isBusy = true
        defer { isBusy = false }
        errorMessage = nil
        do {
            try await container.workerClient.revokeScopedToken(tokenId: token.tokenId, worker: worker, deviceHandle: handle)
            guard container.policyStore.pairedWorker == worker else { return }
            latestTokenLoad = nil
            tokens.removeAll { $0.id == token.id }
            connectionMessage = "Access revoked."
            container.authLog.append(eventType: "BEARER_TOKEN_REVOKED", summary: "Disconnected AI agent '\(token.label)'")
            await refreshTokens()
        } catch {
            guard container.policyStore.pairedWorker == worker else { return }
            errorMessage = "Couldn’t confirm disconnection. Refresh Apps to check access."
        }
    }

    /// Toggles per-agent local mute (works offline immediately + best-effort server sync, ZERO spending key touch!).
    public func toggleAgentMute(clientId: String) async {
        let nextMuted = !container.policyStore.isAgentMuted(clientId)
        container.policyStore.setAgentMuted(clientId, muted: nextMuted)
        container.authLog.append(
            eventType: nextMuted ? "AGENT_MUTED" : "AGENT_UNMUTED",
            summary: "\(nextMuted ? "Muted" : "Unmuted") agent \(clientId)"
        )
        if let worker = container.policyStore.pairedWorker,
           let handle = try? container.loadOrInitializeDeviceIdentity() {
            try? await container.workerClient.setAgentMuted(clientId: clientId, muted: nextMuted, worker: worker, deviceHandle: handle)
            await container.inboxService.refreshNow(deviceHandle: handle)
        }
    }
}
