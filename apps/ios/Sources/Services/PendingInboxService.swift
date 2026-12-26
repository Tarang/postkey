import Foundation
import Observation

public enum InboxConnectionState: String, Sendable {
    case disconnected = "Offline / Polling"
    case polling = "Pull Inbox Active"
    case websocketConnected = "Live WS + Pull Active"
}

/// Push-independent live Pending Inbox combining pull polling + foreground WebSocket
/// (authenticated via single-use short-lived WS ticket from `POST /v1/ws/ticket`).
///
/// Key Separation Guarantee:
/// - Runs exclusively with `device-kem` & `device-auth` (`AfterFirstUnlockThisDeviceOnly`) —
///   NEVER touches or prompts for biometric spending keys!
/// - Decrypts incoming PQ envelopes and decodes raw unsigned tx bytes STRICTLY locally via `PostkeyCore`.
@MainActor
@Observable
public final class PendingInboxService {
    public private(set) var connectionState: InboxConnectionState = .disconnected
    public private(set) var pendingApprovals: [ClearSigningDisplayModel] = []
    public private(set) var mutedPendingApprovals: [ClearSigningDisplayModel] = []
    public private(set) var rejectedDecodeItems: [(approvalId: String, requestCode: String, reason: String)] = []
    public private(set) var pendingConsents: [PendingOAuthConsentDTO] = []
    public private(set) var coordinatorFrozen: Bool = false
    public private(set) var lastSyncedAt: Date?
    public private(set) var lastSyncError: String?

    private let workerClient: WorkerAPIClient
    private let coreBridge: PostkeyCoreBridging
    private let verifier: IndependentVerifierService
    private let policyStore: LocalPolicyStore
    private let authLog: AuthorizationLogStore

    private var refreshID = UUID()
    private var pollingTask: Task<Void, Never>?
    private var wsTask: Task<Void, Never>?
    private var activeWebSocket: URLSessionWebSocketTask?

    public init(
        workerClient: WorkerAPIClient,
        coreBridge: PostkeyCoreBridging,
        verifier: IndependentVerifierService,
        policyStore: LocalPolicyStore,
        authLog: AuthorizationLogStore
    ) {
        self.workerClient = workerClient
        self.coreBridge = coreBridge
        self.verifier = verifier
        self.policyStore = policyStore
        self.authLog = authLog
    }

    public func startForegroundSync(deviceHandleProvider: @escaping @Sendable () -> OpaqueDeviceIdentityHandle?) {
        stopSync()
        connectionState = .polling

        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                if let handle = deviceHandleProvider() {
                    await self.refreshNow(deviceHandle: handle)
                }
                try? await Task.sleep(for: .seconds(5))
            }
        }

        wsTask = Task { [weak self] in
            var backoffSeconds: UInt64 = 1
            while !Task.isCancelled {
                guard let self else { break }
                if let worker = self.policyStore.pairedWorker,
                   let handle = deviceHandleProvider() {
                    let connected = await self.runWebSocketSession(worker: worker, deviceHandle: handle)
                    backoffSeconds = connected ? 1 : min(backoffSeconds * 2, 30)
                }
                try? await Task.sleep(for: .seconds(backoffSeconds))
            }
        }
    }

    public func stopSync() {
        refreshID = UUID()
        pollingTask?.cancel()
        pollingTask = nil
        wsTask?.cancel()
        wsTask = nil
        activeWebSocket?.cancel(with: .goingAway, reason: nil)
        activeWebSocket = nil
        connectionState = .disconnected
    }

    func resetForWalletChange() {
        stopSync()
        pendingApprovals = []
        mutedPendingApprovals = []
        rejectedDecodeItems = []
        pendingConsents = []
        coordinatorFrozen = false
        lastSyncedAt = nil
        lastSyncError = nil
    }

    func removeDeclined(_ approvalId: String) {
        refreshID = UUID()
        pendingApprovals.removeAll { $0.approvalId == approvalId }
        mutedPendingApprovals.removeAll { $0.approvalId == approvalId }
    }

    func isCurrent(_ model: ClearSigningDisplayModel) -> Bool {
        pendingApprovals.contains {
            $0.approvalId == model.approvalId && $0.sequence == model.sequence &&
            $0.verifiedUnsignedPayload == model.verifiedUnsignedPayload && !$0.policyDecision.isBlocked
        }
    }

    public func refreshNow(deviceHandle: OpaqueDeviceIdentityHandle) async {
        guard let worker = policyStore.pairedWorker,
              let pocket = policyStore.pocketConfig else {
            return
        }

        let generation = UUID()
        refreshID = generation
        do {
            let inbox = try await workerClient.fetchDeviceInbox(worker: worker, deviceHandle: deviceHandle)
            guard !Task.isCancelled, generation == refreshID, worker == policyStore.pairedWorker,
                  pocket == policyStore.pocketConfig else { return }
            coordinatorFrozen = inbox.frozen
            pendingConsents = inbox.pendingConsents
            lastSyncedAt = Date()
            lastSyncError = nil

            if let head = inbox.eventHead {
                _ = try? authLog.verifyAndRecordWorkerHead(head, worker: worker)
            }

            // If local freeze happened while offline, sync it to Coordinator automatically once reachable!
            if policyStore.isLocallyFrozen && !policyStore.state.localFreezeSyncedWithCoordinator {
                if (try? await workerClient.setCoordinatorFreeze(
                    frozen: true,
                    reason: policyStore.state.localFreezeReason,
                    worker: worker,
                    deviceHandle: deviceHandle
                )) != nil, worker == policyStore.pairedWorker {
                    policyStore.markCoordinatorFreezeSynced()
                }
            }

            guard generation == refreshID else { return }
            await processWireApprovals(
                inbox.pendingApprovals,
                worker: worker,
                pocket: pocket,
                deviceHandle: deviceHandle
            )
        } catch {
            guard !Task.isCancelled, generation == refreshID, worker == policyStore.pairedWorker else { return }
            lastSyncError = error.localizedDescription
        }
    }

    /// Processes raw wire approvals strictly locally: decrypts PQ envelope (if sealed), verifies Worker signature,
    /// decodes raw unsigned tx/UserOp bytes locally (NEVER trusting Worker summary), and runs independent verification.
    public func processWireApprovals(
        _ items: [PendingApprovalWireItem],
        worker: PairedWorkerConfig,
        pocket: PocketConfiguration,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async {
        let generation = refreshID
        var visible: [ClearSigningDisplayModel] = []
        var muted: [ClearSigningDisplayModel] = []
        var rejected: [(String, String, String)] = []

        for item in items where item.state == .pendingApproval {
            guard !Task.isCancelled, generation == refreshID else { return }
            do {
                let model = try decodeSingleWireItem(
                    item: item,
                    worker: worker,
                    pocket: pocket,
                    deviceHandle: deviceHandle
                )
                let independentlyVerified = await verifier.independentlyVerify(
                    model: model,
                    rpcPrefs: policyStore.state.rpcPreferences,
                    spendLimits: policyStore.state.spendLimits,
                    spendHistory: policyStore.state.spendHistory
                )
                let verifiedModel = policyStore.applyingPriceRequirement(to: independentlyVerified)
                if policyStore.isAgentMuted(verifiedModel.untrustedContext.clientId) {
                    muted.append(verifiedModel)
                } else {
                    visible.append(verifiedModel)
                }
            } catch {
                // Fail closed! Unrecognized or tampered payload is NEVER given an Approve button.
                rejected.append((item.approvalId, item.requestCode, error.localizedDescription))
            }
        }

        guard !Task.isCancelled, generation == refreshID,
              worker == policyStore.pairedWorker, pocket == policyStore.pocketConfig else { return }
        pendingApprovals = visible
        mutedPendingApprovals = muted
        rejectedDecodeItems = rejected
    }

    /// Strictly requires a Worker-signed X-Wing/HPKE `sealed_envelope` bound to the pinned `worker.workerId`.
    /// Cleartext unsigned payloads without a verified sealed envelope are HARD-REJECTED (fail closed)!
    public func decodeSingleWireItem(
        item: PendingApprovalWireItem,
        worker: PairedWorkerConfig,
        pocket: PocketConfiguration,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) throws -> ClearSigningDisplayModel {
        guard let sealed = item.sealedEnvelope else {
            throw CoreBridgeError.invalidEnvelope("Missing X-Wing/HPKE sealed_envelope — cleartext inbox payloads are refused.")
        }

        // Pin expectedWorkerId strictly to the paired Worker configuration (NEVER envelope.workerId!)
        let decrypted = try coreBridge.decryptAndVerifyApprovalEnvelope(
            handle: deviceHandle,
            envelope: sealed,
            expectedWorkerId: worker.workerId,
            workerPubEd25519: worker.workerPubEd25519Base64Url,
            workerPubMlDsa65: worker.workerPubMlDsa65Base64Url
        )
        guard let rawPayloadBytes = WireEncoding.hexToData(decrypted.unsignedTxHex) else {
            throw CoreBridgeError.invalidHexPayload
        }
        let payloadFormat: ExecutionPayloadFormat = decrypted.txKind == "erc4337_v07"
            ? .erc4337PackedUserOp
            : .eip1559UnsignedRlp

        return try coreBridge.decodeAndEvaluateTransaction(
            payloadBytes: rawPayloadBytes,
            format: payloadFormat,
            chainId: decrypted.chainId,
            approvalId: decrypted.approvalId,
            quoteId: decrypted.quoteId,
            requestCode: decrypted.requestCode,
            sequence: decrypted.sequence,
            expiresAt: Date(timeIntervalSince1970: TimeInterval(decrypted.expiresAt)),
            estimatedL1DataFeeWei: decrypted.estimatedL1DataFeeWei,
            agentId: decrypted.agentId,
            agentName: decrypted.agentName,
            statedReason: decrypted.statedReason,
            pocketAddress: pocket.pocketAddress,
            addressBook: policyStore.state.addressBook,
            externalVaultAddress: policyStore.externalVaultAddress,
            outboundHistory: policyStore.state.outboundHistory,
            spendLimits: policyStore.state.spendLimits,
            spendHistory: policyStore.state.spendHistory,
            mutedAgents: policyStore.state.mutedAgentIds,
            rejectionBackoff: policyStore.state.rejectionBackoffByClient,
            smartAccountFactoryAddress: pocket.smartAccountFactoryAddress,
            expectedSwapGuardAddress: policyStore.state.rpcPreferences.swapGuardAddress(for: decrypted.chainId),
            isLocallyFrozen: policyStore.isLocallyFrozen
        )
    }

    /// Validates that a WebSocket URL strictly matches the pinned Worker origin (`wss://` + exact host & port)
    /// and NEVER carries a bearer token in query parameters.
    public nonisolated static func validateWebSocketURL(
        _ wsURL: URL,
        pinnedWorkerURL: URL,
        allowLoopbackWsInDebug: Bool = false
    ) throws {
        guard let scheme = wsURL.scheme?.lowercased(),
              let wsHost = wsURL.host?.lowercased(),
              let workerHost = pinnedWorkerURL.host?.lowercased(),
              !wsHost.isEmpty else {
            throw WorkerAPIError.insecureWorkerOrigin(wsURL.absoluteString)
        }
        let schemeOK: Bool
        if scheme == "wss" {
            schemeOK = true
        } else {
            #if DEBUG
            schemeOK = allowLoopbackWsInDebug && scheme == "ws" && (wsHost == "127.0.0.1" || wsHost == "localhost")
            #else
            schemeOK = false
            #endif
        }
        guard schemeOK, wsHost == workerHost, wsURL.port == pinnedWorkerURL.port else {
            throw WorkerAPIError.insecureWorkerOrigin("WS origin \(wsURL.absoluteString) does not match pinned Worker \(pinnedWorkerURL.absoluteString)")
        }
        if let comps = URLComponents(url: wsURL, resolvingAgainstBaseURL: false),
           let items = comps.queryItems {
            let forbidden = ["token", "bearer", "access_token", "authorization"]
            for q in items where forbidden.contains(q.name.lowercased()) {
                throw WorkerAPIError.insecureWorkerOrigin("Forbidden auth parameter '\(q.name)' in WS query string")
            }
        }
    }

    private func runWebSocketSession(worker: PairedWorkerConfig, deviceHandle: OpaqueDeviceIdentityHandle) async -> Bool {
        do {
            // Single-use short-lived WS ticket (NEVER bearer token in query!)
            let ticketRes = try await workerClient.requestWebSocketTicket(worker: worker, deviceHandle: deviceHandle)
            guard !Task.isCancelled, worker == policyStore.pairedWorker,
                  let wsURL = URL(string: ticketRes.wsUrl) else { return false }
            try Self.validateWebSocketURL(wsURL, pinnedWorkerURL: worker.workerURL)
            let session = WorkerAPIClient.makeHardenedNoRedirectSession()
            let task = session.webSocketTask(with: wsURL)
            activeWebSocket = task
            defer {
                task.cancel(with: .goingAway, reason: nil)
                if activeWebSocket === task {
                    activeWebSocket = nil
                }
                session.invalidateAndCancel()
            }
            task.resume()
            connectionState = .websocketConnected

            while !Task.isCancelled {
                let message = try await task.receive()
                guard !Task.isCancelled, worker == policyStore.pairedWorker else { return false }
                switch message {
                case .string(let text):
                    if let data = text.data(using: .utf8),
                       let event = try? JSONDecoder().decode(WorkerWsEvent.self, from: data) {
                        if event.type != "pong" {
                            await refreshNow(deviceHandle: deviceHandle)
                        }
                    }
                case .data:
                    await refreshNow(deviceHandle: deviceHandle)
                @unknown default:
                    break
                }
            }
            return true
        } catch {
            guard !Task.isCancelled, worker == policyStore.pairedWorker else { return false }
            connectionState = .polling
            return false
        }
    }
}

import CryptoKit
