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

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var pendingConsents: [PendingOAuthConsentDTO] {
        container.inboxService.pendingConsents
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
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else { return }
        do {
            let result = try await container.workerClient.listScopedTokens(worker: worker, deviceHandle: handle)
            guard container.policyStore.pairedWorker == worker else { return }
            tokens = result
            if errorMessage == tokenLoadError { errorMessage = nil }
            tokenLoadError = nil
        } catch {
            guard !Task.isCancelled else { return }
            tokenLoadError = error.localizedDescription
            errorMessage = tokenLoadError
        }
    }

    /// Approves or denies a pending OAuth `/authorize` consent.
    /// Hard-refuses to approve any consent requesting forbidden scopes (sign/approve/policy/register/vault)!
    public func decideConsent(_ consent: PendingOAuthConsentDTO, approve: Bool) async {
        guard !isBusy else { return }
        errorMessage = nil
        connectionMessage = nil
        if approve {
            guard !consent.scopes.isEmpty else {
                errorMessage = "Blocked login request with empty permissions."
                return
            }
            let nowSec = Int64(Date().timeIntervalSince1970)
            guard nowSec < consent.expiresAt else {
                errorMessage = "This agent login request has expired."
                return
            }
            guard let uri = URL(string: consent.redirectUri),
                  let scheme = uri.scheme?.lowercased(),
                  let host = uri.host?.lowercased(),
                  scheme == "https" || (scheme == "http" && (host == "127.0.0.1" || host == "localhost")) else {
                errorMessage = "Blocked insecure redirect URL: \(consent.redirectUri)"
                return
            }
            let forbidden = AllowedAgentScope.forbiddenScopes(in: consent.scopes)
            guard forbidden.isEmpty else {
                errorMessage = "Blocked unsafe requested permissions: \(forbidden.joined(separator: ", "))"
                return
            }
        }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Scan the QR code in your browser to connect an app first."
            return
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
            container.authLog.append(
                eventType: approve ? "OAUTH_CONSENT_APPROVED" : "OAUTH_CONSENT_DENIED",
                summary: "\(approve ? "Approved" : "Denied") AI client '\(consent.clientName)' (\(consent.redirectHost))"
            )
            connectionMessage = approve ? "Access allowed. Return to your browser to finish connecting." : "Access denied."
            await container.inboxService.refreshNow(deviceHandle: handle)
        } catch {
            errorMessage = error.localizedDescription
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
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else { return }
        do {
            try await container.workerClient.revokeScopedToken(tokenId: token.tokenId, worker: worker, deviceHandle: handle)
            container.authLog.append(eventType: "BEARER_TOKEN_REVOKED", summary: "Disconnected AI agent '\(token.label)'")
            await refreshTokens()
        } catch {
            errorMessage = error.localizedDescription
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
