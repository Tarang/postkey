import Foundation
import Observation

/// Manages OAuth 2.1 `/authorize` phone-approved agent consents, scoped static Bearer tokens,
/// and per-agent local Mute controls (all via `device-auth`, never unlocking spending keys!).
@MainActor
@Observable
public final class OAuthConsentViewModel {
    public var tokens: [ScopedBearerTokenInfo] = []
    public var newTokenLabel: String = ""
    public var selectedNewTokenScopes: Set<AllowedAgentScope> = [
        .portfolioRead, .inspectRead, .quoteCreate, .approvalRequest, .approvalRead
    ]
    public var newlyMintedSecretToken: String?
    public var errorMessage: String?
    public var isBusy: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var pendingConsents: [PendingOAuthConsentDTO] {
        container.inboxService.pendingConsents
    }

    public func refreshTokens() async {
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else { return }
        do {
            tokens = try await container.workerClient.listScopedTokens(worker: worker, deviceHandle: handle)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Approves or denies a pending OAuth `/authorize` consent.
    /// Hard-refuses to approve any consent requesting forbidden scopes (sign/approve/policy/register/vault)!
    public func decideConsent(_ consent: PendingOAuthConsentDTO, approve: Bool) async {
        errorMessage = nil
        if approve {
            guard !consent.scopes.isEmpty else {
                errorMessage = "Blocked OAuth consent with empty scopes."
                return
            }
            let nowSec = Int64(Date().timeIntervalSince1970)
            guard nowSec <= consent.expiresAt else {
                errorMessage = "OAuth consent request has expired."
                return
            }
            guard let uri = URL(string: consent.redirectUri),
                  let scheme = uri.scheme?.lowercased(),
                  let host = uri.host?.lowercased(),
                  scheme == "https" || (scheme == "http" && (host == "127.0.0.1" || host == "localhost")) else {
                errorMessage = "Blocked insecure OAuth redirect URI: \(consent.redirectUri)"
                return
            }
            let forbidden = AllowedAgentScope.forbiddenScopes(in: consent.scopes)
            guard forbidden.isEmpty else {
                errorMessage = "Blocked forbidden OAuth scopes: \(forbidden.joined(separator: ", "))"
                return
            }
        }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Worker not paired."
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
                summary: "\(approve ? "Approved" : "Denied") OAuth client '\(consent.clientName)' (\(consent.redirectHost)) scopes=\(consent.scopes.joined(separator: ","))"
            )
            await container.inboxService.refreshNow(deviceHandle: handle)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func mintStaticBearerToken() async {
        errorMessage = nil
        let label = newTokenLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !label.isEmpty else {
            errorMessage = "Enter a label for the agent/CLI token."
            return
        }
        guard !selectedNewTokenScopes.isEmpty else {
            errorMessage = "Select at least one allowed read/quote scope."
            return
        }
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            errorMessage = "Pair with your Worker first."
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
            newTokenLabel = ""
            container.authLog.append(
                eventType: "BEARER_TOKEN_MINTED",
                summary: "Minted static token \(minted.tokenId) ('\(label)') with scopes \(minted.scopes.joined(separator: ","))"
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
            container.authLog.append(eventType: "BEARER_TOKEN_REVOKED", summary: "Revoked token \(token.tokenId) ('\(token.label)')")
            await refreshTokens()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Toggles per-agent local mute (works offline immediately + best-effort Worker sync, ZERO spending key touch!).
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
