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
    case paired(PairedWorkerConfig)
}

/// Mutually authenticated QR Pairing orchestrator (DESIGN.md §3.3, board #10, #11, #12, #13).
/// 1. Validates HTTPS Worker origin & non-expired `expires_at` from QR (never transmits raw bootstrap secret).
/// 2. Computes deterministic CBOR `bootstrap_mac` covering all device pubkeys + pocket address/mode/pubKey.
/// 3. Verifies Worker `worker_pub_fingerprint` + composite Ed25519 + ML-DSA-65 challenge signature.
/// 4. Displays short `pairing_commitment_code` side-by-side with CLI for human confirmation.
/// 5. Signs wallet-key Proof-of-Possession (`secp256k1_eip191` or `p256_sha256`) & activates device!
@MainActor
@Observable
public final class PairingViewModel {
    public var step: PairingStep = .scanQR
    public var manualQrInput: String = ""
    public var errorMessage: String?
    public var isBusy: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
        if let worker = container.policyStore.pairedWorker {
            step = .paired(worker)
        }
    }

    public func handleScannedQRString(_ rawJson: String) async {
        errorMessage = nil
        guard let pocket = container.policyStore.pocketConfig else {
            errorMessage = "Create or restore a Pocket wallet before pairing."
            return
        }
        guard let data = rawJson.data(using: .utf8),
              let qr = try? JSONDecoder().decode(PairingQRPayload.self, from: data) else {
            errorMessage = "Invalid Postkey pairing QR code."
            return
        }
        guard qr.v == "postkey/v1" else {
            errorMessage = "Unsupported pairing protocol version: \(qr.v)"
            return
        }
        let nowSec = Int64(Date().timeIntervalSince1970)
        guard nowSec <= qr.expiresAt else {
            errorMessage = "Pairing QR code has expired. Generate a fresh QR from postkey-admin."
            return
        }
        guard let workerURL = URL(string: qr.workerUrl) else {
            errorMessage = "Malformed Worker URL in QR."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            try container.workerClient.validateWorkerOrigin(workerURL)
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

            // Verify Worker ID & public key fingerprint match the QR code (prevents MITM / TOFU!)
            guard challengeRes.workerId == qr.workerId else {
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

            step = .awaitingCommitmentConfirmation(
                qr: qr,
                challenge: challengeRes,
                localCommitmentCode: localCommitment
            )
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Executes step 2 after the user visually confirms the commitment code matches the admin CLI terminal.
    /// Signs BOTH `device-auth` proof AND wallet-key Proof-of-Possession (with biometric spending-key check)!
    public func confirmCommitmentAndActivate() async {
        guard case .awaitingCommitmentConfirmation(let qr, let challenge, _) = step,
              let workerURL = URL(string: qr.workerUrl),
              let pocket = container.policyStore.pocketConfig else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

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
                    localizedReason: "Sign wallet ownership proof to complete Postkey pairing"
                )
                defer { SecureMemory.zeroize(&rawKek) }
                let spendingHandle = try container.coreBridge.unsealSpendingKey(sealedBlob: sealedBlob, wrappingKey32: rawKek)
                walletPopSig = try container.coreBridge.signPairingPopEoa(handle: spendingHandle, transcriptCbor: popTranscript)
                walletPopScheme = "secp256k1_eip191"

            case .smartAccountP256:
                let p256Sig = try container.spendingStore.signSmartPocketMessageSHA256(
                    popTranscript,
                    localizedReason: "Sign Secure Enclave P-256 ownership proof to complete pairing"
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

            let paired = PairedWorkerConfig(
                workerURL: workerURL,
                workerId: qr.workerId,
                workerPubEd25519Base64Url: challenge.workerPubEd25519,
                workerPubMlDsa65Base64Url: challenge.workerPubMlDsa65,
                workerPubFingerprint: qr.workerPubFingerprint,
                deviceId: confirmRes.deviceId,
                pocketId: confirmRes.pocketId,
                pairedAt: Date()
            )
            container.policyStore.savePairedWorker(paired)
            container.authLog.append(
                eventType: "WORKER_PAIRED",
                summary: "Mutually paired with Worker \(paired.workerId) (\(workerURL.host ?? ""))"
            )
            step = .paired(paired)
            container.startLiveServices()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func cancelConfirmation() {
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
