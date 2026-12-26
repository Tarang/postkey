import CryptoKit
import Foundation
import Observation
import UIKit

public enum PairingStep: Sendable, Equatable {
    case scanQR
    case awaitingCommitmentConfirmation(
        qr: PairingQRPayload,
        challenge: PairChallengeResponse,
        localCommitmentCode: String
    )
    /// A subsequent app connection uses the phone's existing pairing.
    case reviewLink(PendingOAuthConsentDTO)
    case paired(PairedWorkerConfig)
}

/// Mutually authenticated QR Pairing orchestrator (DESIGN.md §3.3, board #10, #11, #12, #13).
/// 1. Validates HTTPS Worker origin & non-expired `expires_at` from QR (never transmits raw bootstrap secret).
/// 2. Computes deterministic CBOR `bootstrap_mac` covering all device pubkeys + pocket address/mode/pubKey.
/// 3. Verifies Worker `worker_pub_fingerprint` + composite Ed25519 + ML-DSA-65 challenge signature.
/// 4. Checks the challenge commitment locally. The user compares the codes on the iPhone and the browser.
/// 5. Signs wallet-key Proof-of-Possession (`secp256k1_eip191` or `p256_sha256`) & activates device!
@MainActor
@Observable
public final class PairingViewModel {
    public private(set) var step: PairingStep = .scanQR
    public var errorMessage: String?
    public var isBusy: Bool = false
    public private(set) var linkedApp: PendingOAuthConsentDTO?
    public var biometryName: String { container.biometricRecovery.biometryDisplayName }
    public var walletAddress: String? { container.policyStore.pocketConfig?.pocketAddress }

    public var pendingLink: PendingOAuthConsentDTO? {
        switch step {
        case .awaitingCommitmentConfirmation(_, let challenge, _): return challenge.consent
        case .reviewLink(let consent): return consent
        default: return nil
        }
    }

    private let container: AppContainer
    private let consents: OAuthConsentViewModel
    private var reviewWorker: PairedWorkerConfig?

    public init(container: AppContainer, scanForLink: Bool = true, consents: OAuthConsentViewModel? = nil) {
        self.container = container
        self.consents = consents ?? OAuthConsentViewModel(container: container)
        if !scanForLink, let worker = container.policyStore.pairedWorker {
            step = .paired(worker)
        }
    }

    private static func sameOrigin(_ url: URL, _ expected: URL) -> Bool {
        url.scheme?.lowercased() == expected.scheme?.lowercased()
            && url.host?.lowercased() == expected.host?.lowercased()
            && (url.port ?? 443) == (expected.port ?? 443)
    }

    /// Only present permissions that this phone can actually approve. An app
    /// name, even a recognizable one, is never used to validate a connection.
    private func validateLink(_ consent: PendingOAuthConsentDTO?, nonce: String) -> Bool {
        guard let consent, consent.consentId == nonce, nonce.hasPrefix("lnk_") else {
            errorMessage = "Couldn’t verify this connection. Start again from the app you trust."
            return false
        }
        if let issue = OAuthConsentViewModel.approvalIssue(consent) {
            errorMessage = issue
            return false
        }
        return true
    }

    public func handleScannedQRString(_ rawJson: String) async {
        guard !isBusy, step == .scanQR else { return }
        errorMessage = nil
        guard let pocket = container.policyStore.pocketConfig else {
            errorMessage = "Create or restore your wallet before linking this iPhone."
            return
        }
        guard let data = rawJson.data(using: .utf8),
              let qr = try? JSONDecoder().decode(PairingQRPayload.self, from: data) else {
            errorMessage = "Scan the QR code on the Postkey page in your browser. The six digits are for comparison only."
            return
        }
        guard qr.walletRoute != nil || (qr.v == "postkey/v1" && !qr.pairingNonce.hasPrefix("lnk_")) else {
            errorMessage = "This isn’t a valid Postkey code. Start again in the app you want to connect."
            return
        }
        let nowSec = Int64(Date().timeIntervalSince1970)
        guard nowSec < qr.expiresAt else {
            errorMessage = "This code expired. Request a new code and scan it again."
            return
        }
        guard let workerURL = URL(string: qr.workerUrl),
              workerURL.user == nil, workerURL.password == nil,
              workerURL.query == nil, workerURL.fragment == nil,
              workerURL.path.isEmpty || workerURL.path == "/" else {
            errorMessage = "This QR code has an invalid address. Start again in the app you want to connect."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            try container.workerClient.validateWorkerOrigin(workerURL)
            guard WireEncoding.base64UrlDecode(qr.macKey)?.count == 32,
                  WireEncoding.base64UrlDecode(qr.workerPubFingerprint)?.count == 32 else {
                errorMessage = "This code is incomplete. Request a new code and scan it again."
                return
            }
            if let worker = container.policyStore.pairedWorker {
                // Never let a scanned QR replace this phone's pinned identity, endpoint, or route.
                guard Self.sameOrigin(workerURL, worker.workerURL), qr.workerId == worker.workerId,
                      qr.workerPubFingerprint == worker.workerPubFingerprint else {
                    errorMessage = "This code belongs to a different Postkey connection. Use the link in Apps."
                    return
                }
                guard qr.isAppLink else {
                    errorMessage = "This iPhone is already linked. Scan the app’s QR code in your browser."
                    return
                }
                let deviceHandle = try container.loadOrInitializeDeviceIdentity()
                let consent: PendingOAuthConsentDTO
                do {
                    consent = try await container.workerClient.reviewLink(
                        pairingNonce: qr.pairingNonce, macKey: qr.macKey,
                        worker: worker, deviceHandle: deviceHandle
                    )
                } catch WorkerAPIError.httpError(_, "LINK_CLAIMED", _) {
                    // A network interruption or a closed review can leave the
                    // request pending. Resume only this phone’s matching inbox
                    // item without asking the Worker to move the link.
                    await container.inboxService.refreshNow(deviceHandle: deviceHandle)
                    guard container.inboxService.lastSyncError == nil,
                          let existing = consents.pendingConsents.first(where: { $0.consentId == qr.pairingNonce }),
                          existing.expiresAt == qr.expiresAt else {
                        errorMessage = "This code was already scanned. Check Apps or start again for a new code."
                        return
                    }
                    consent = existing
                }
                guard container.policyStore.pairedWorker == worker, container.policyStore.pocketConfig == pocket else {
                    throw WorkerAPIError.notPaired
                }
                guard !Task.isCancelled else { return }
                guard validateLink(consent, nonce: qr.pairingNonce) else { return }
                reviewWorker = worker
                step = .reviewLink(consent)
                return
            }
            if qr.isAppLink {
                if let origin = PostkeyDeployment.origin, !Self.sameOrigin(workerURL, origin) {
                    throw CoreBridgeError.workerSignatureInvalid
                }
                if let fingerprint = PostkeyDeployment.fingerprint, qr.workerPubFingerprint != fingerprint {
                    throw CoreBridgeError.workerSignatureInvalid
                }
            }
            let deviceHandle = try container.loadOrInitializeDeviceIdentity()

            let pocketPubKeyB64Url: String?
            if let hexPk = pocket.smartAccountP256PubKeyHex, let pkBytes = WireEncoding.hexToData(hexPk) {
                pocketPubKeyB64Url = WireEncoding.base64UrlEncode(pkBytes)
            } else {
                pocketPubKeyB64Url = nil
            }

            if pocket.pocketMode == .smartAccountP256 && pocket.smartAccountFactoryAddress == nil {
                throw CoreBridgeError.serializationError("Smart Pocket is missing persisted PostkeyAccountFactory address.")
            }

            let macInput = PairingBootstrapMacInput(
                workerId: qr.workerId,
                pairingNonce: qr.pairingNonce,
                expiresAt: qr.expiresAt,
                macKeyBase64Url: qr.macKey,
                deviceId: deviceHandle.deviceId,
                publicKeys: deviceHandle.publicKeys,
                pocketAddress: pocket.pocketAddress,
                pocketMode: pocket.pocketMode,
                pocketPubKey: pocketPubKeyB64Url,
                backupOwner: pocket.ledgerBackupOwnerAddress,
                factoryAddress: pocket.smartAccountFactoryAddress,
                accountSalt: pocket.smartAccountSaltHex
            )
            let bootstrapMac = try container.coreBridge.computePairingBootstrapMac(macInput)

            let challengeReq = PairChallengeRequest(
                pairingNonce: qr.pairingNonce,
                expiresAt: qr.expiresAt,
                bootstrapMac: bootstrapMac,
                deviceId: deviceHandle.deviceId,
                deviceName: UIDevice.current.name,
                platform: "ios",
                deviceAuthPubEd25519: deviceHandle.publicKeys.deviceAuthPubEd25519,
                deviceAuthPubMlDsa65: deviceHandle.publicKeys.deviceAuthPubMlDsa65,
                deviceKemPubX25519: deviceHandle.publicKeys.deviceKemPubX25519,
                deviceKemPubMlKem768: deviceHandle.publicKeys.deviceKemPubMlKem768,
                pocketAddress: pocket.pocketAddress,
                pocketMode: pocket.pocketMode.rawValue,
                pocketPubKey: pocketPubKeyB64Url,
                backupOwner: pocket.ledgerBackupOwnerAddress,
                factoryAddress: pocket.smartAccountFactoryAddress,
                accountSalt: pocket.smartAccountSaltHex,
                initCodeHash: nil
            )

            let challengeRes = try await container.workerClient.pairChallenge(workerURL: workerURL, request: challengeReq)
            guard !Task.isCancelled else { return }

            // Verify Worker ID & public key fingerprint match the QR code (prevents MITM / TOFU!)
            guard challengeRes.workerId == qr.workerId, challengeRes.expiresAt == qr.expiresAt else {
                throw CoreBridgeError.workerSignatureInvalid
            }
            let computedFingerprint = try computeWorkerFingerprint(
                ed25519: challengeRes.workerPubEd25519,
                mldsa65: challengeRes.workerPubMlDsa65
            )
            guard computedFingerprint == qr.workerPubFingerprint else {
                throw CoreBridgeError.workerSignatureInvalid
            }

            // Verify Worker composite signature over exact challenge transcript (`worker/src/do/coordinator.ts`)
            guard let edPubBytes = WireEncoding.base64UrlDecode(deviceHandle.publicKeys.deviceAuthPubEd25519),
                  let dsaPubBytes = WireEncoding.base64UrlDecode(deviceHandle.publicKeys.deviceAuthPubMlDsa65),
                  let xPubBytes = WireEncoding.base64UrlDecode(deviceHandle.publicKeys.deviceKemPubX25519),
                  let kemPubBytes = WireEncoding.base64UrlDecode(deviceHandle.publicKeys.deviceKemPubMlKem768) else {
                throw CoreBridgeError.serializationError("Invalid device public key encoding")
            }
            let pocketPubBytes = pocketPubKeyB64Url.flatMap(WireEncoding.base64UrlDecode) ?? Data()
            let pubBundleSha256 = Data(SHA256.hash(data: DeterministicCBOR.encode(.map([
                "device_auth_pub_ed25519": .bytes(edPubBytes),
                "device_auth_pub_mldsa65": .bytes(dsaPubBytes),
                "device_kem_pub_mlkem768": .bytes(kemPubBytes),
                "device_kem_pub_x25519": .bytes(xPubBytes),
                "pocket_address": .text(pocket.pocketAddress.lowercased()),
                "pocket_mode": .text(pocket.pocketMode.rawValue),
                "pocket_pub_key": .bytes(pocketPubBytes)
            ]))))

            let workerTranscript = DeterministicCBOR.encode(.map([
                "device_id": .text(deviceHandle.deviceId),
                "device_pub_bundle_sha256": .bytes(pubBundleSha256),
                "domain": .text("postkey/v1/pair-worker-challenge"),
                "expires_at": .int(challengeRes.expiresAt),
                "pairing_nonce": .text(qr.pairingNonce),
                "version": .text("postkey/v1"),
                "worker_challenge_nonce": .text(challengeRes.workerChallengeNonce),
                "worker_id": .text(qr.workerId)
            ]))
            let validWorkerSig = try container.coreBridge.verifyWorkerCompositeSignature(
                transcriptCbor: workerTranscript,
                workerPubEd25519: challengeRes.workerPubEd25519,
                workerPubMlDsa65: challengeRes.workerPubMlDsa65,
                signatureBase64Url: challengeRes.workerSignature
            )
            guard validWorkerSig else {
                throw CoreBridgeError.workerSignatureInvalid
            }

            // Independently compute pairing commitment code & verify match with Worker before asking human to confirm!
            let localCommitment = try container.coreBridge.computePairingCommitment(
                workerId: qr.workerId,
                pairingNonce: qr.pairingNonce,
                workerChallengeNonce: challengeRes.workerChallengeNonce,
                deviceId: deviceHandle.deviceId,
                pocketAddress: pocket.pocketAddress
            )
            guard localCommitment.uppercased() == challengeRes.pairingCommitmentCode.uppercased() else {
                throw CoreBridgeError.workerSignatureInvalid
            }

            if qr.isAppLink {
                guard validateLink(challengeRes.consent, nonce: qr.pairingNonce) else { return }
            } else if challengeRes.consent != nil {
                // An owner setup QR never requests app access.
                throw WorkerAPIError.invalidResponse
            }
            step = .awaitingCommitmentConfirmation(
                qr: qr,
                challenge: challengeRes,
                localCommitmentCode: localCommitment
            )
        } catch CoreBridgeError.workerSignatureInvalid {
            errorMessage = "This code doesn’t match Postkey. Close the page and start again from the app you trust."
        } catch let error as WorkerAPIError {
            switch error {
            case .insecureWorkerOrigin:
                errorMessage = "This code points to an insecure address. Start again from the app you trust."
            case .httpError(_, "PAIRING_NONCE_REUSED", _), .httpError(_, "PAIRING_EXPIRED", _),
                 .httpError(_, "LINK_EXPIRED", _), .httpError(_, "LINK_CLAIMED", _),
                 .httpError(_, "LINK_UNAVAILABLE", _):
                errorMessage = "This code was used or expired. Request a new code and scan it again."
            case .httpError(_, "DEVICE_ID_ALREADY_EXISTS", _):
                errorMessage = "This iPhone is already linked. Check Apps, then start a new connection."
            case .httpError(_, "CONTRACTS_NOT_CONFIGURED", _), .httpError(_, "UNPINNED_FACTORY_ADDRESS", _):
                errorMessage = "This wallet’s Ledger setup doesn’t match the Postkey service. Check the configured network and account factory before connecting."
            case .transportError:
                errorMessage = "Couldn’t reach Postkey. Check your internet connection and try a new code."
            default:
                errorMessage = "Postkey couldn’t accept this code. Start again in the app you want to connect."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Called only after the person has reviewed the app, code, address and permissions.
    /// Only first-time pairing needs biometric proof of wallet ownership.
    public func confirmCommitmentAndActivate() async {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        if case .reviewLink(let consent) = step, let worker = reviewWorker {
            await approveLink(consent, worker: worker)
            return
        }
        guard case .awaitingCommitmentConfirmation(let qr, let challenge, _) = step,
              let workerURL = URL(string: qr.workerUrl),
              let pocket = container.policyStore.pocketConfig else {
            return
        }
        guard container.policyStore.pairedWorker == nil else {
            errorMessage = "This iPhone is already linked. Return to Apps and start a new connection."
            return
        }
        guard Int64(Date().timeIntervalSince1970) < challenge.expiresAt else {
            errorMessage = "This code expired. Cancel and scan a new code."
            return
        }
        if qr.isAppLink, !validateLink(challenge.consent, nonce: qr.pairingNonce) { return }

        do {
            let deviceHandle = try container.loadOrInitializeDeviceIdentity()
            let popTranscript = try container.coreBridge.buildPairingPopTranscript(
                workerId: qr.workerId,
                pairingNonce: qr.pairingNonce,
                workerChallengeNonce: challenge.workerChallengeNonce,
                deviceId: deviceHandle.deviceId,
                pocketAddress: pocket.pocketAddress,
                pocketMode: pocket.pocketMode,
                backupOwner: pocket.ledgerBackupOwnerAddress,
                factoryAddress: pocket.smartAccountFactoryAddress,
                accountSalt: pocket.smartAccountSaltHex
            )

            let walletPopSig: String
            let walletPopScheme: String
            switch pocket.pocketMode {
            case .standardEOA:
                let (sealedBlob, wrappedKek) = try container.spendingStore.loadSealedStandardVault()
                var rawKek = try container.spendingStore.unwrapVaultKeyWithFreshBiometry(
                    wrappedKek,
                    localizedReason: "Confirm that you own this wallet to link your iPhone to Postkey."
                )
                defer { SecureMemory.zeroize(&rawKek) }
                let spendingHandle = try container.coreBridge.unsealSpendingKey(sealedBlob: sealedBlob, wrappingKey32: rawKek)
                walletPopSig = try container.coreBridge.signPairingPopEoa(handle: spendingHandle, transcriptCbor: popTranscript)
                walletPopScheme = "secp256k1_eip191"

            case .smartAccountP256:
                let p256Sig = try container.spendingStore.signSmartPocketMessageSHA256(
                    popTranscript,
                    localizedReason: "Confirm that you own this wallet to link your iPhone to Postkey."
                )
                // Worker `verifyP256Pop` expects base64url of 64-byte raw `r || s`
                walletPopSig = WireEncoding.base64UrlEncode(p256Sig.r + p256Sig.s)
                walletPopScheme = "p256_sha256"
            }

            // Exact `postkey/v1/pair-device-confirm` transcript matching `worker/src/do/coordinator.ts`!
            let deviceConfirmTranscript = DeterministicCBOR.encode(.map([
                "device_id": .text(deviceHandle.deviceId),
                "domain": .text("postkey/v1/pair-device-confirm"),
                "pairing_nonce": .text(qr.pairingNonce),
                "pocket_address": .text(pocket.pocketAddress.lowercased()),
                "pocket_mode": .text(pocket.pocketMode.rawValue),
                "version": .text("postkey/v1"),
                "worker_challenge_nonce": .text(challenge.workerChallengeNonce),
                "worker_id": .text(qr.workerId)
            ]))
            let deviceAuthSig = try container.coreBridge.signDeviceCompositeTranscript(
                handle: deviceHandle,
                transcriptCbor: deviceConfirmTranscript
            )

            let confirmReq = PairConfirmRequest(
                pairingNonce: qr.pairingNonce,
                deviceId: deviceHandle.deviceId,
                deviceAuthSignature: deviceAuthSig,
                walletPopSignature: walletPopSig,
                walletPopScheme: walletPopScheme
            )

            let confirmRes = try await container.workerClient.pairConfirm(workerURL: workerURL, request: confirmReq)
            guard confirmRes.status == "active", confirmRes.deviceId == deviceHandle.deviceId,
                  confirmRes.pocketAddress.lowercased() == pocket.pocketAddress.lowercased(),
                  confirmRes.pocketMode == pocket.pocketMode.rawValue,
                  container.policyStore.pairedWorker == nil,
                  container.policyStore.pocketConfig == pocket else {
                throw WorkerAPIError.invalidResponse
            }

            let paired = PairedWorkerConfig(
                workerURL: workerURL,
                workerId: qr.workerId,
                workerPubEd25519Base64Url: challenge.workerPubEd25519,
                workerPubMlDsa65Base64Url: challenge.workerPubMlDsa65,
                workerPubFingerprint: qr.workerPubFingerprint,
                deviceId: confirmRes.deviceId,
                pocketId: confirmRes.pocketId,
                pairedAt: Date(),
                walletRoute: qr.walletRoute
            )
            container.policyStore.savePairedWorker(paired)
            container.authLog.append(
                eventType: "WORKER_PAIRED",
                summary: "Mutually paired with Worker \(paired.workerId) (\(workerURL.host ?? ""))"
            )
            // Save registration before the separate OAuth decision. A timeout
            // must never send a registered phone through wallet activation twice.
            if let consent = challenge.consent {
                await approveLink(consent, worker: paired)
            } else {
                step = .paired(paired)
            }
            container.startLiveServices()
        } catch is WorkerAPIError {
            errorMessage = "Couldn’t finish linking this iPhone. Check your connection and scan a new code."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func approveLink(_ consent: PendingOAuthConsentDTO, worker: PairedWorkerConfig) async {
        guard container.policyStore.pairedWorker == worker else {
            errorMessage = "Your connection changed. Return to Apps and start again."
            return
        }
        // Share the same scope, expiry, callback, signing and audit checks as Apps.
        if await consents.decideConsent(consent, approve: true) {
            linkedApp = consent
        } else {
            errorMessage = consents.errorMessage ?? "Check Apps for the latest decision on this request."
        }
        reviewWorker = nil
        step = .paired(worker)
    }

    /// Only an already linked phone can send a signed denial. Cancelling a
    /// first scan leaves the phone unregistered and grants no access.
    public func denyLink() async -> Bool {
        guard !isBusy, case .reviewLink(let consent) = step,
              let worker = reviewWorker, container.policyStore.pairedWorker == worker else { return false }
        isBusy = true
        defer { isBusy = false }
        errorMessage = nil
        guard await consents.decideConsent(consent, approve: false) else {
            errorMessage = consents.errorMessage ?? "Check Apps for the latest decision on this request."
            return false
        }
        reviewWorker = nil
        step = .scanQR
        return true
    }

    public func cancelConfirmation() {
        guard !isBusy else { return }
        reviewWorker = nil
        linkedApp = nil
        step = .scanQR
        errorMessage = nil
    }

    /// Byte-for-byte match with `worker/src/crypto/pq.ts:computeWorkerPubFingerprint`.
    public nonisolated static func computeWorkerFingerprint(ed25519: String, mldsa65: String) throws -> String {
        guard let edBytes = WireEncoding.base64UrlDecode(ed25519),
              let dsaBytes = WireEncoding.base64UrlDecode(mldsa65) else {
            throw CoreBridgeError.workerSignatureInvalid
        }
        let cbor = DeterministicCBOR.encode(.map([
            "domain": .text("postkey/v1/worker-pub-fingerprint"),
            "ed25519": .bytes(edBytes),
            "ml_dsa_65": .bytes(dsaBytes)
        ]))
        let digest = Data(SHA256.hash(data: cbor))
        return WireEncoding.base64UrlEncode(digest)
    }

    private func computeWorkerFingerprint(ed25519: String, mldsa65: String) throws -> String {
        try Self.computeWorkerFingerprint(ed25519: ed25519, mldsa65: mldsa65)
    }
}
