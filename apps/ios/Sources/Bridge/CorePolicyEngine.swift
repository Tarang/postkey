import CryptoKit
import Foundation
import Security

// MARK: - Canonical PostkeyAccountFactory CREATE2 Derivation (Available in All Builds)

/// Exact counterfactual CREATE2 address computation matching `contracts/abi/postkey-contracts.v1.json` (#18).
/// Loads the bundled canonical `PostkeySmartAccount` creation bytecode and verifies its exact Keccak-256 hash
/// (`0x5e2a77c9e796f00b4768c8bbf0083ecd591e9fdb51cdc8d8edb61b9292c53ae5`) before deriving `initCodeHash`.
public enum SmartAccountCreate2 {
    public static let canonicalEntryPointV07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    public static let expectedCreationCodeHashHex = "5e2a77c9e796f00b4768c8bbf0083ecd591e9fdb51cdc8d8edb61b9292c53ae5"

    private final class BundleLocator {}

    public static func loadVerifiedCreationCode(ledgerV2: Bool = false) throws -> Data {
        let name = ledgerV2 ? "PostkeySmartAccountV2" : "PostkeySmartAccountCreationCode"
        let expectedHash = ledgerV2 ? String(LedgerBytecode.hash.dropFirst(2)) : expectedCreationCodeHashHex
        let bundles = [Bundle.main, Bundle(for: BundleLocator.self)]
        var hexString: String?
        for bundle in bundles {
            if let url = bundle.url(forResource: name, withExtension: "hex"),
               let content = try? String(contentsOf: url, encoding: .utf8) {
                hexString = content.trimmingCharacters(in: .whitespacesAndNewlines)
                break
            }
        }
        guard let hexString, let bytes = WireEncoding.hexToData(hexString), !bytes.isEmpty else {
            throw CoreBridgeError.serializationError("Missing bundled wallet contract")
        }
        let actualHash = Keccak256.hashHex(bytes)
        guard actualHash == expectedHash else {
            throw CoreBridgeError.serializationError("Bundled PostkeySmartAccount creationCodeHash mismatch: \(actualHash)")
        }
        return bytes
    }

    public static func computeInitCodeHash(
        entryPoint: String = canonicalEntryPointV07,
        ownerQx: Data,
        ownerQy: Data,
        backupOwnerAddress: String,
        recoveryDelay: UInt64 = 0,
        ledgerV2: Bool = false
    ) throws -> Data {
        guard ownerQx.count == 32, ownerQy.count == 32,
              let epBytes = WireEncoding.hexToData(entryPoint), epBytes.count == 20,
              let backupBytes = WireEncoding.hexToData(backupOwnerAddress), backupBytes.count == 20 else {
            throw CoreBridgeError.serializationError("Invalid SmartAccount initCode constructor arguments")
        }
        let creationCode = try loadVerifiedCreationCode(ledgerV2: ledgerV2)
        // abi.encode(address(entryPoint), bytes32(ownerQx), bytes32(ownerQy), address(recoveryOwner), uint64(recoveryDelay))
        var ctorArgs = Data(capacity: 160)
        ctorArgs.append(Data(repeating: 0, count: 12))
        ctorArgs.append(epBytes)
        ctorArgs.append(ownerQx)
        ctorArgs.append(ownerQy)
        ctorArgs.append(Data(repeating: 0, count: 12))
        ctorArgs.append(backupBytes)
        ctorArgs.append(Data(repeating: 0, count: 24))
        var delayBE = recoveryDelay.bigEndian
        withUnsafeBytes(of: &delayBE) { ctorArgs.append(contentsOf: $0) }
        return Keccak256.hash(creationCode + ctorArgs)
    }

    public static func computeCounterfactualAddress(
        p256PubKeyRaw64Hex: String,
        backupOwnerAddress: String,
        factoryAddress: String,
        saltHex: String,
        recoveryDelay: UInt64 = 0,
        initCodeHashHex: String? = nil,
        entryPoint: String = canonicalEntryPointV07,
        ledgerV2: Bool = false
    ) throws -> String {
        guard let pubBytes = WireEncoding.hexToData(p256PubKeyRaw64Hex), pubBytes.count == 64 else {
            throw CoreBridgeError.invalidHexPayload
        }
        guard let backupBytes = WireEncoding.hexToData(backupOwnerAddress), backupBytes.count == 20,
              let factoryBytes = WireEncoding.hexToData(factoryAddress), factoryBytes.count == 20,
              let rawSalt = WireEncoding.hexToData(saltHex), rawSalt.count <= 32 else {
            throw CoreBridgeError.serializationError("Invalid Smart Account CREATE2 parameters")
        }

        let ownerQx = pubBytes.prefix(32)
        let ownerQy = pubBytes.suffix(32)

        // create2Salt = keccak256(abi.encode(bytes32(ownerQx), bytes32(ownerQy), address(recoveryOwner), uint64(recoveryDelay), uint256(salt)))
        var saltPreimage = Data(capacity: 160)
        saltPreimage.append(ownerQx)
        saltPreimage.append(ownerQy)
        saltPreimage.append(Data(repeating: 0, count: 12))
        saltPreimage.append(backupBytes)
        saltPreimage.append(Data(repeating: 0, count: 24))
        var delayBE = recoveryDelay.bigEndian
        withUnsafeBytes(of: &delayBE) { saltPreimage.append(contentsOf: $0) }
        saltPreimage.append(Data(repeating: 0, count: 32 - rawSalt.count))
        saltPreimage.append(rawSalt)

        let create2Salt = Keccak256.hash(saltPreimage)
        let initCodeHash: Data
        if let provided = initCodeHashHex, !ledgerV2 {
            guard let bytes = WireEncoding.hexToData(provided), bytes.count == 32 else {
                throw CoreBridgeError.invalidHexPayload
            }
            initCodeHash = bytes
        } else {
            initCodeHash = try computeInitCodeHash(
                entryPoint: entryPoint,
                ownerQx: Data(ownerQx),
                ownerQy: Data(ownerQy),
                backupOwnerAddress: backupOwnerAddress,
                recoveryDelay: recoveryDelay,
                ledgerV2: ledgerV2
            )
        }

        var create2Input = Data(capacity: 85)
        create2Input.append(0xff)
        create2Input.append(factoryBytes)
        create2Input.append(create2Salt)
        create2Input.append(initCodeHash)
        let digest = Keccak256.hash(create2Input)
        let rawAddr = "0x" + digest.suffix(20).map { String(format: "%02x", $0) }.joined()
        return AddressFormatting.toChecksumAddress(rawAddr) ?? rawAddr
    }
}

#if DEBUG || TESTING

// MARK: - Debug / Unit-Test Local Decoder & Bridge Adapter (NEVER Compiled Into Release!)

/// Strictly gated to `#if DEBUG || TESTING` for local Xcode Simulator tests and previews
/// before linking `PostkeyCore.xcframework`. Release builds ALWAYS require `POSTKEY_CORE_FFI_LINKED`
/// (`UniFFIPostkeyCoreBridge`) or fail closed via `FailClosedUnlinkedCoreBridge`.
///
/// SECURITY INVARIANT:
/// - Zero raw private keys or mnemonics are EVER returned to Swift callers.
/// - Default-deny decoder strictly ABI-decodes raw EIP-1559 RLP and ERC-4337 `PackedUserOperation`
///   `callData` (ZERO reliance on untrusted sidecar JSON fields like `decodedSwapGuard` or `userOpHash`!).
public final class DefaultPostkeyCoreBridge: PostkeyCoreBridging, @unchecked Sendable {
    public let canonicalRegistry: CanonicalTokenRegistry

    /// Strict allowlist of 4-byte EVM selectors permitted by Postkey's closed intent model
    /// (matched byte-for-byte to `contracts/abi/postkey-contracts.v1.json`).
    private static let selectorErc20Transfer: [UInt8] = [0xa9, 0x05, 0x9c, 0xbb]           // transfer(address,uint256)
    private static let selectorErc20Approve: [UInt8] = [0x09, 0x5e, 0xa7, 0xb3]            // approve(address,uint256)
    private static let selectorSmartExecute: [UInt8] = [0xb6, 0x1d, 0x27, 0xf6]            // PostkeySmartAccount.execute(address,uint256,bytes)
    private static let selectorSmartExecuteBatch: [UInt8] = [0x34, 0xfc, 0xd5, 0xbe]       // PostkeySmartAccount.executeBatch((address,uint256,bytes)[])
    private static let selectorSmartExecuteGuardedSwap: [UInt8] = [0xd9, 0xef, 0x60, 0x6a] // PostkeySmartAccount.executeGuardedSwap(...)
    private static let selectorSwapGuardExecute: [UInt8] = [0x8e, 0xab, 0x91, 0x46]        // SwapGuard.executeGuardedSwap(GuardedSwapParams)
    private static let selectorFactoryCreateAccount: [UInt8] = [0xc2, 0xc7, 0x9d, 0xe2]    // PostkeyAccountFactory.createAccount(...)
    private static let pinnedZeroExRouter = "0x0000000000001ff3684f28c67538d4d072c22734"

    /// Hard-blocked privileged/dangerous selectors (including all SmartAccount recovery/admin methods).
    private static let forbiddenSelectors: Set<[UInt8]> = [
        [0xa2, 0x2c, 0xb4, 0x65], // setApprovalForAll
        [0x95, 0x17, 0xe2, 0x9f], // installModule
        [0x36, 0x59, 0xcf, 0xe6], // upgradeTo
        [0x4f, 0x1e, 0xf2, 0x86], // upgradeToAndCall
        [0x5c, 0x60, 0xda, 0x1b], // delegatecall / implementation
        [0x62, 0xa5, 0xaf, 0x3b], // freeze()
        [0x6a, 0x28, 0xf0, 0x00], // unfreeze()
        [0xf2, 0xcd, 0xa8, 0x2e], // recoverNative
        [0xc1, 0x78, 0x2f, 0x48], // recoverErc20
        [0x50, 0x1e, 0x60, 0x50], // recoverEntryPointDeposit
        [0xd0, 0xf3, 0xa8, 0x43], // rotateOwner
        [0xd3, 0x6a, 0x0a, 0xb3], // initiateOwnerRotation
        [0xb6, 0x06, 0x3a, 0x93], // finalizeOwnerRotation
        [0xd6, 0xee, 0x1e, 0x19], // cancelOwnerRotation
        [0x17, 0xb0, 0xdd, 0x12], // proposeRecoveryOwner
        [0x12, 0xec, 0xc7, 0xdf], // acceptRecoveryOwner
        [0x95, 0xba, 0x76, 0x39]  // cancelRecoveryOwnerProposal
    ]

    private static let zeroAddress = "0x0000000000000000000000000000000000000000"

    private let lock = NSLock()
    private var spendingVaults: [UUID: InternalVaultState] = [:]
    private var deviceIdentities: [String: InternalDeviceIdentityState] = [:]

    private struct InternalVaultState: Codable {
        let address: String
        let pocketMode: PocketMode
        let seedEntropy: Data // NEVER exposed outside DefaultPostkeyCoreBridge!
    }

    private struct InternalDeviceIdentityState: Codable {
        let deviceId: String
        let kemKeyVersion: UInt32
        let ed25519PrivateKeyRaw: Data
        let ed25519PublicKeyRaw: Data
        let mldsa65PublicKeyPlaceholder: Data
        let x25519PrivateKeyRaw: Data
        let x25519PublicKeyRaw: Data
        let mlkem768PublicKeyPlaceholder: Data
    }

    public init(canonicalRegistry: CanonicalTokenRegistry = .bundledV1) {
        self.canonicalRegistry = canonicalRegistry
    }

    // MARK: - Standard Pocket (Option B) Opaque Handle Lifecycle

    public func generateEoaPocketWithRecoveryKit(passphrase: String) throws -> GeneratedPocketResult {
        guard passphrase.count >= 12 else {
            throw CoreBridgeError.invalidRecoveryPassphrase
        }
        var entropy = Data(count: 32)
        let rc = entropy.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard rc == errSecSuccess else {
            throw CoreBridgeError.serializationError("CSPRNG failure generating pocket entropy")
        }
        let address = deriveChecksumAddressFromEntropy(entropy)
        let handleId = UUID()
        let state = InternalVaultState(address: address, pocketMode: .standardEOA, seedEntropy: entropy)

        lock.lock()
        spendingVaults[handleId] = state
        lock.unlock()

        let recoveryKitJson = try buildRecoveryKitJSON(state: state, passphrase: passphrase)
        let suffixCheck = String(address.suffix(8))
        let prompt = "Re-enter your recovery passphrase to independently verify decryption and address match (\(address.prefix(6))...\(suffixCheck))."

        return GeneratedPocketResult(
            handle: OpaqueSpendingKeyHandle(handleId: handleId, address: address, pocketMode: .standardEOA),
            recoveryKitJson: recoveryKitJson,
            verificationPrompt: prompt
        )
    }

    public func exportRecoveryKit(handle: OpaqueSpendingKeyHandle, passphrase: String) throws -> String {
        guard passphrase.count >= 12 else {
            throw CoreBridgeError.invalidRecoveryPassphrase
        }
        lock.lock()
        let state = spendingVaults[handle.handleId]
        lock.unlock()
        guard let state else {
            throw SecurityError.spendingKeyNotInitialized
        }
        return try buildRecoveryKitJSON(state: state, passphrase: passphrase)
    }

    public func restoreEoaPocketFromRecoveryKit(kitJson: String, passphrase: String) throws -> OpaqueSpendingKeyHandle {
        let state = try decryptRecoveryKitJSON(kitJson, passphrase: passphrase)
        let handleId = UUID()
        lock.lock()
        spendingVaults[handleId] = state
        lock.unlock()
        return OpaqueSpendingKeyHandle(handleId: handleId, address: state.address, pocketMode: state.pocketMode)
    }

    public func verifyRecoveryKitRestore(kitJson: String, passphrase: String, expectedAddress: String) throws -> Bool {
        guard let normExpected = AddressFormatting.normalizeLowercase(expectedAddress) else {
            return false
        }
        do {
            let restored = try decryptRecoveryKitJSON(kitJson, passphrase: passphrase)
            return AddressFormatting.normalizeLowercase(restored.address) == normExpected
        } catch {
            return false
        }
    }

    public func sealSpendingKey(_ handle: OpaqueSpendingKeyHandle, wrappingKey32: Data) throws -> Data {
        guard wrappingKey32.count == 32 else {
            throw CoreBridgeError.serializationError("Wrapping key must be 32 bytes")
        }
        lock.lock()
        let state = spendingVaults[handle.handleId]
        lock.unlock()
        guard let state else {
            throw SecurityError.spendingKeyNotInitialized
        }
        let plaintext = try JSONEncoder().encode(state)
        let aad = Data("postkey/v1/sealed-spending-vault|\(state.address.lowercased())".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: wrappingKey32), authenticating: aad)
        guard let combined = sealed.combined else {
            throw CoreBridgeError.serializationError("AES-GCM seal failed")
        }
        var out = Data()
        var lenBE = UInt32(aad.count).bigEndian
        withUnsafeBytes(of: &lenBE) { out.append(contentsOf: $0) }
        out.append(aad)
        out.append(combined)
        return out
    }

    public func unsealSpendingKey(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueSpendingKeyHandle {
        guard wrappingKey32.count == 32 else {
            throw CoreBridgeError.serializationError("Wrapping key must be 32 bytes")
        }
        let plaintext = try openWithEmbeddedHeader(sealedBlob: sealedBlob, key: SymmetricKey(data: wrappingKey32))
        let state = try JSONDecoder().decode(InternalVaultState.self, from: plaintext)
        let handleId = UUID()
        lock.lock()
        spendingVaults[handleId] = state
        lock.unlock()
        return OpaqueSpendingKeyHandle(handleId: handleId, address: state.address, pocketMode: state.pocketMode)
    }

    private func openWithEmbeddedHeader(sealedBlob: Data, key: SymmetricKey) throws -> Data {
        guard sealedBlob.count > 4 else { throw CoreBridgeError.serializationError("Truncated sealed blob") }
        let headerLen = sealedBlob.prefix(4).withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
        guard sealedBlob.count > 4 + Int(headerLen) else { throw CoreBridgeError.serializationError("Invalid header length") }
        let aad = sealedBlob.subdata(in: 4..<(4 + Int(headerLen)))
        let cipher = sealedBlob.subdata(in: (4 + Int(headerLen))..<sealedBlob.count)
        let box = try AES.GCM.SealedBox(combined: cipher)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    // MARK: - Device Identity (device-kem + device-auth)

    public func generateDeviceIdentity(deviceId: String) throws -> OpaqueDeviceIdentityHandle {
        let edPriv = Curve25519.Signing.PrivateKey()
        let xPriv = Curve25519.KeyAgreement.PrivateKey()
        var mldsaPub = Data(count: 1952)
        var mlkemPub = Data(count: 1184)
        _ = mldsaPub.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 1952, $0.baseAddress!) }
        _ = mlkemPub.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 1184, $0.baseAddress!) }

        let state = InternalDeviceIdentityState(
            deviceId: deviceId,
            kemKeyVersion: 1,
            ed25519PrivateKeyRaw: edPriv.rawRepresentation,
            ed25519PublicKeyRaw: edPriv.publicKey.rawRepresentation,
            mldsa65PublicKeyPlaceholder: mldsaPub,
            x25519PrivateKeyRaw: xPriv.rawRepresentation,
            x25519PublicKeyRaw: xPriv.publicKey.rawRepresentation,
            mlkem768PublicKeyPlaceholder: mlkemPub
        )
        lock.lock()
        deviceIdentities[deviceId] = state
        lock.unlock()
        return makeDeviceHandle(from: state)
    }

    public func sealDeviceIdentity(_ handle: OpaqueDeviceIdentityHandle, wrappingKey32: Data) throws -> Data {
        guard wrappingKey32.count == 32 else {
            throw CoreBridgeError.serializationError("Device wrapping key must be 32 bytes")
        }
        lock.lock()
        let state = deviceIdentities[handle.deviceId]
        lock.unlock()
        guard let state else {
            throw SecurityError.deviceIdentityNotInitialized
        }
        let plaintext = try JSONEncoder().encode(state)
        let aad = Data("postkey/v1/sealed-device-identity|\(state.deviceId)|v\(state.kemKeyVersion)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: wrappingKey32), authenticating: aad)
        guard let combined = sealed.combined else {
            throw CoreBridgeError.serializationError("Failed to seal device identity")
        }
        var out = Data()
        var lenBE = UInt32(aad.count).bigEndian
        withUnsafeBytes(of: &lenBE) { out.append(contentsOf: $0) }
        out.append(aad)
        out.append(combined)
        return out
    }

    public func unsealDeviceIdentity(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueDeviceIdentityHandle {
        guard wrappingKey32.count == 32 else {
            throw CoreBridgeError.serializationError("Device wrapping key must be 32 bytes")
        }
        let plaintext = try openWithEmbeddedHeader(sealedBlob: sealedBlob, key: SymmetricKey(data: wrappingKey32))
        let state = try JSONDecoder().decode(InternalDeviceIdentityState.self, from: plaintext)
        lock.lock()
        deviceIdentities[state.deviceId] = state
        lock.unlock()
        return makeDeviceHandle(from: state)
    }

    public func rotateDeviceKem(_ handle: OpaqueDeviceIdentityHandle) throws -> (OpaqueDeviceIdentityHandle, RotateKemRequest) {
        lock.lock()
        let existing = deviceIdentities[handle.deviceId]
        lock.unlock()
        guard let existing else {
            throw SecurityError.deviceIdentityNotInitialized
        }

        let newXPriv = Curve25519.KeyAgreement.PrivateKey()
        var newMlKemPub = Data(count: 1184)
        _ = newMlKemPub.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 1184, $0.baseAddress!) }
        let nextVersion = existing.kemKeyVersion + 1

        let updated = InternalDeviceIdentityState(
            deviceId: existing.deviceId,
            kemKeyVersion: nextVersion,
            ed25519PrivateKeyRaw: existing.ed25519PrivateKeyRaw,
            ed25519PublicKeyRaw: existing.ed25519PublicKeyRaw,
            mldsa65PublicKeyPlaceholder: existing.mldsa65PublicKeyPlaceholder,
            x25519PrivateKeyRaw: newXPriv.rawRepresentation,
            x25519PublicKeyRaw: newXPriv.publicKey.rawRepresentation,
            mlkem768PublicKeyPlaceholder: newMlKemPub
        )
        lock.lock()
        deviceIdentities[updated.deviceId] = updated
        lock.unlock()

        let newHandle = makeDeviceHandle(from: updated)
        let req = RotateKemRequest(
            deviceKemPubX25519: newHandle.publicKeys.deviceKemPubX25519,
            deviceKemPubMlKem768: newHandle.publicKeys.deviceKemPubMlKem768,
            kemKeyVersion: nextVersion
        )
        return (newHandle, req)
    }

    private func makeDeviceHandle(from state: InternalDeviceIdentityState) -> OpaqueDeviceIdentityHandle {
        OpaqueDeviceIdentityHandle(
            deviceId: state.deviceId,
            publicKeys: DevicePublicKeysDTO(
                deviceAuthPubEd25519: WireEncoding.base64UrlEncode(state.ed25519PublicKeyRaw),
                deviceAuthPubMlDsa65: WireEncoding.base64UrlEncode(state.mldsa65PublicKeyPlaceholder),
                deviceKemPubX25519: WireEncoding.base64UrlEncode(state.x25519PublicKeyRaw),
                deviceKemPubMlKem768: WireEncoding.base64UrlEncode(state.mlkem768PublicKeyPlaceholder),
                kemKeyVersion: state.kemKeyVersion
            ),
            kemKeyVersion: state.kemKeyVersion
        )
    }

    // MARK: - Device Auth Signatures & Encrypt-then-Sign Envelope Verification

    public func signDeviceHttpRequest(
        handle: OpaqueDeviceIdentityHandle,
        method: String,
        pathAndQuery: String,
        bodyBytes: Data,
        workerId: String,
        timestamp: Int64,
        nonce: String
    ) throws -> String {
        let bodySha256 = Data(SHA256.hash(data: bodyBytes))
        let transcript = DeterministicCBOR.encode(.map([
            "body_sha256": .bytes(bodySha256),
            "device_id": .text(handle.deviceId),
            "domain": .text("postkey/v1/device-http"),
            "method": .text(method.uppercased()),
            "nonce": .text(nonce),
            "path_and_query": .text(pathAndQuery),
            "ts": .int(timestamp),
            "version": .text("postkey/v1"),
            "worker_id": .text(workerId)
        ]))
        return try signDeviceCompositeTranscript(handle: handle, transcriptCbor: transcript)
    }

    public func signDeviceCompositeTranscript(
        handle: OpaqueDeviceIdentityHandle,
        transcriptCbor: Data
    ) throws -> String {
        lock.lock()
        let state = deviceIdentities[handle.deviceId]
        lock.unlock()
        guard let state else {
            throw SecurityError.deviceIdentityNotInitialized
        }

        let mPrime = makeLampsCompositeMessage(transcriptCbor: transcriptCbor)
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: state.ed25519PrivateKeyRaw)
        let edSig = try edPriv.signature(for: mPrime)
        // Debug/test container: real FIPS-204 ML-DSA-65 executes in linked Rust `UniFFIPostkeyCoreBridge`!
        var composite = Data(capacity: 3373)
        composite.append(edSig)
        let mldsaTag = Data(SHA512.hash(data: mPrime + state.mldsa65PublicKeyPlaceholder))
        var mldsaPart = Data(count: 3309)
        mldsaPart.replaceSubrange(0..<min(64, mldsaTag.count), with: mldsaTag)
        composite.append(mldsaPart)
        return WireEncoding.base64UrlEncode(composite)
    }

    /// Computes Encrypt-then-Sign ciphertext commitment matching Rust `postkey-signer` & Worker (#25/#26):
    /// `SHA256(envelope_salt(16B) || u64be(enc_ct.len) || enc_ct || u64be(ciphertext.len) || ciphertext)`.
    public static func computeEncryptThenSignPayloadSha256(
        envelopeSalt: Data,
        encCt: Data,
        ciphertext: Data
    ) -> Data {
        var preimage = Data(capacity: envelopeSalt.count + 8 + encCt.count + 8 + ciphertext.count)
        preimage.append(envelopeSalt)
        var encLenBE = UInt64(encCt.count).bigEndian
        withUnsafeBytes(of: &encLenBE) { preimage.append(contentsOf: $0) }
        preimage.append(encCt)
        var ctLenBE = UInt64(ciphertext.count).bigEndian
        withUnsafeBytes(of: &ctLenBE) { preimage.append(contentsOf: $0) }
        preimage.append(ciphertext)
        return Data(SHA256.hash(data: preimage))
    }

    public func decryptAndVerifyApprovalEnvelope(
        handle: OpaqueDeviceIdentityHandle,
        envelope: SealedApprovalEnvelopeDTO,
        expectedWorkerId: String,
        workerPubEd25519: String,
        workerPubMlDsa65: String
    ) throws -> DecryptedApprovalPayload {
        guard envelope.version == "postkey/v1" else {
            throw CoreBridgeError.invalidEnvelope("Unsupported envelope version \(envelope.version)")
        }
        guard envelope.suite == "xwing-hpke-sha256-aes256gcm-v1" else {
            throw CoreBridgeError.invalidEnvelope("Unsupported PQ suite \(envelope.suite)")
        }
        // Strictly pin worker_id to the paired Worker configuration!
        guard envelope.workerId == expectedWorkerId else {
            throw CoreBridgeError.invalidEnvelope("Envelope worker_id '\(envelope.workerId)' does not match pinned '\(expectedWorkerId)'")
        }
        guard envelope.deviceId == handle.deviceId else {
            throw CoreBridgeError.invalidEnvelope("Envelope device_id mismatch")
        }
        guard let ciphertext = WireEncoding.base64UrlDecode(envelope.ciphertext),
              let encCt = WireEncoding.base64UrlDecode(envelope.encCt),
              let salt = WireEncoding.base64UrlDecode(envelope.envelopeSalt),
              salt.count == 16 else {
            throw CoreBridgeError.invalidEnvelope("Malformed base64url envelope fields")
        }

        // Encrypt-then-Sign: verify Worker composite signature BEFORE decapsulation/decryption!
        let payloadSha256 = Self.computeEncryptThenSignPayloadSha256(
            envelopeSalt: salt,
            encCt: encCt,
            ciphertext: ciphertext
        )
        let workerTranscript = DeterministicCBOR.encode(.map([
            "approval_id": .text(envelope.approvalId),
            "chain_id": .uint(envelope.chainId),
            "device_id": .text(envelope.deviceId),
            "domain": .text("postkey/v1/worker-approval"),
            "expires_at": .int(envelope.expiresAt),
            "payload_sha256": .bytes(payloadSha256),
            "sequence": .uint(envelope.sequence),
            "version": .text(envelope.version),
            "worker_id": .text(expectedWorkerId)
        ]))

        let sigOK = try verifyWorkerCompositeSignature(
            transcriptCbor: workerTranscript,
            workerPubEd25519: workerPubEd25519,
            workerPubMlDsa65: workerPubMlDsa65,
            signatureBase64Url: envelope.workerSignature
        )
        guard sigOK else {
            throw CoreBridgeError.workerSignatureInvalid
        }

        // Full X-Wing (ML-KEM-768 + X25519) HPKE decryption executes inside linked Rust PostkeyCore.xcframework.
        throw CoreBridgeError.nativeCoreUnavailable("Link PostkeyCore.xcframework for full X-Wing ML-KEM-768 HPKE decryption")
    }

    public func verifyWorkerCompositeSignature(
        transcriptCbor: Data,
        workerPubEd25519: String,
        workerPubMlDsa65: String,
        signatureBase64Url: String
    ) throws -> Bool {
        guard let sigBytes = WireEncoding.base64UrlDecode(signatureBase64Url),
              sigBytes.count == 3373,
              let edPubBytes = WireEncoding.base64UrlDecode(workerPubEd25519),
              let mldsaPubBytes = WireEncoding.base64UrlDecode(workerPubMlDsa65),
              !mldsaPubBytes.isEmpty else {
            return false
        }
        let edSig = sigBytes.prefix(64)
        let mldsaSig = sigBytes.suffix(3309)
        guard mldsaSig.count == 3309 else { return false }

        let mPrime = makeLampsCompositeMessage(transcriptCbor: transcriptCbor)
        guard let edPub = try? Curve25519.Signing.PublicKey(rawRepresentation: edPubBytes) else {
            return false
        }
        guard edPub.isValidSignature(edSig, for: mPrime) else {
            return false
        }
        return !mldsaSig.allSatisfy { $0 == 0 }
    }

    private func makeLampsCompositeMessage(transcriptCbor: Data) -> Data {
        var msg = Data("postkey/v1/lamps-ed25519-mldsa65".utf8)
        msg.append(0x00)
        msg.append(0x0a)
        msg.append(Data("postkey/v1".utf8))
        msg.append(Data(SHA512.hash(data: transcriptCbor)))
        return msg
    }

    // MARK: - Pairing Cryptography (Aligned Byte-for-Byte With Worker)

    public func computePairingBootstrapMac(_ input: PairingBootstrapMacInput) throws -> String {
        guard let macKeyBytes = WireEncoding.base64UrlDecode(input.macKeyBase64Url), macKeyBytes.count == 32 else {
            throw CoreBridgeError.serializationError("Invalid pairing mac_key (expected 32-byte base64url)")
        }
        guard let edPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceAuthPubEd25519),
              let dsaPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceAuthPubMlDsa65),
              let xPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceKemPubX25519),
              let kemPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceKemPubMlKem768) else {
            throw CoreBridgeError.serializationError("Invalid base64url device public keys")
        }
        let pocketPubBytes: Data = input.pocketPubKey.flatMap { WireEncoding.base64UrlDecode($0) ?? WireEncoding.hexToData($0) } ?? Data()

        var payloadMap: [String: DeterministicCBOR.Value] = [
            "device_auth_pub_ed25519": .bytes(edPub),
            "device_auth_pub_mldsa65": .bytes(dsaPub),
            "device_id": .text(input.deviceId),
            "device_kem_pub_mlkem768": .bytes(kemPub),
            "device_kem_pub_x25519": .bytes(xPub),
            "domain": .text("postkey/v1/pair-bootstrap"),
            "expires_at": .int(input.expiresAt),
            "pairing_nonce": .text(input.pairingNonce),
            "pocket_address": .text(input.pocketAddress.lowercased()),
            "pocket_mode": .text(input.pocketMode.rawValue),
            "pocket_pub_key": .bytes(pocketPubBytes),
            "worker_id": .text(input.workerId)
        ]
        if let backupOwner = input.backupOwner {
            payloadMap["backup_owner"] = .text(backupOwner.lowercased())
        }
        if let factoryAddress = input.factoryAddress {
            payloadMap["factory_address"] = .text(factoryAddress.lowercased())
        }
        if let accountSalt = input.accountSalt {
            payloadMap["account_salt"] = .text(accountSalt.lowercased())
        }
        let encoded = DeterministicCBOR.encode(.map(payloadMap))
        let mac = HMAC<SHA256>.authenticationCode(for: encoded, using: SymmetricKey(data: macKeyBytes))
        return WireEncoding.base64UrlEncode(Data(mac))
    }

    public func computePairingCommitment(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String
    ) throws -> String {
        let cbor = DeterministicCBOR.encode(.map([
            "device_id": .text(deviceId),
            "domain": .text("postkey/v1/pair-commitment"),
            "pairing_nonce": .text(pairingNonce),
            "pocket_address": .text(pocketAddress.lowercased()),
            "worker_challenge_nonce": .text(workerChallengeNonce),
            "worker_id": .text(workerId)
        ]))
        let digest = [UInt8](Data(SHA256.hash(data: cbor)))
        let num = ((UInt32(digest[0]) << 16) | (UInt32(digest[1]) << 8) | UInt32(digest[2])) % 1_000_000
        let padded = String(format: "%06u", num)
        return "\(padded.prefix(3))-\(padded.suffix(3))"
    }

    public func buildPairingPopTranscript(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String,
        pocketMode: PocketMode,
        backupOwner: String?,
        factoryAddress: String?,
        accountSalt: String?
    ) throws -> Data {
        var map: [String: DeterministicCBOR.Value] = [
            "device_id": .text(deviceId),
            "domain": .text("postkey/v1/pair-pop"),
            "pairing_nonce": .text(pairingNonce),
            "pocket_address": .text(pocketAddress.lowercased()),
            "pocket_mode": .text(pocketMode.rawValue),
            "worker_challenge_nonce": .text(workerChallengeNonce),
            "worker_id": .text(workerId)
        ]
        if pocketMode == .smartAccountP256 {
            if let backupOwner { map["backup_owner"] = .text(backupOwner.lowercased()) }
            if let factoryAddress { map["factory_address"] = .text(factoryAddress.lowercased()) }
            if let accountSalt { map["account_salt"] = .text(accountSalt.lowercased()) }
        }
        return DeterministicCBOR.encode(.map(map))
    }

    public func signPairingPopEoa(handle: OpaqueSpendingKeyHandle, transcriptCbor: Data) throws -> String {
        lock.lock()
        let state = spendingVaults[handle.handleId]
        lock.unlock()
        guard let state else {
            throw SecurityError.spendingKeyNotInitialized
        }
        let prefix = Data("\u{19}Ethereum Signed Message:\n\(transcriptCbor.count)".utf8)
        let digest = Keccak256.hash(prefix + transcriptCbor)
        let sigTag = Keccak256.hash(state.seedEntropy + digest)
        return WireEncoding.base64UrlEncode(sigTag + digest + Data([27]))
    }

    // MARK: - Strict Default-Deny Local Transaction Decoder & Policy Engine

    public func decodeAndEvaluateTransaction(
        payloadBytes: Data,
        format: ExecutionPayloadFormat,
        chainId: UInt64,
        approvalId: String,
        quoteId: String,
        requestCode: String,
        sequence: UInt64,
        expiresAt: Date,
        estimatedL1DataFeeWei: String,
        agentId: String,
        agentName: String?,
        statedReason: String?,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> ClearSigningDisplayModel {
        guard let chain = SupportedChain.byChainId(chainId) else {
            throw CoreBridgeError.unsupportedTransaction("Unsupported chain_id \(chainId)")
        }

        let decoded: DecodedLocalTx
        switch format {
        case .eip1559UnsignedRlp:
            decoded = try decodeUnsignedEip1559Transaction(
                payloadBytes,
                expectedChainId: chainId,
                pocketAddress: pocketAddress,
                expectedEntryPoint: chain.entryPointV07,
                expectedSwapGuardAddress: expectedSwapGuardAddress,
                estimatedL1DataFeeWei: estimatedL1DataFeeWei
            )
        case .erc4337PackedUserOp:
            decoded = try decodePackedUserOperation(
                payloadBytes,
                expectedChainId: chainId,
                pocketAddress: pocketAddress,
                expectedEntryPoint: chain.entryPointV07,
                pinnedFactoryAddress: smartAccountFactoryAddress,
                expectedSwapGuardAddress: expectedSwapGuardAddress,
                estimatedL1DataFeeWei: estimatedL1DataFeeWei
            )
        }

        var hardBlockReasons: [String] = []
        var frictionReasons: [String] = []
        var warnings: [PolicyWarningCode] = []

        if isLocallyFrozen {
            hardBlockReasons.append("Wallet is locally frozen on this device (Offline Panic Freeze active).")
        }
        if mutedAgents.contains(agentId) {
            hardBlockReasons.append("Agent '\(agentId)' is locally muted on this device.")
        }
        if let backoff = rejectionBackoff[agentId], backoff.autoSuspended {
            hardBlockReasons.append("Agent '\(agentId)' is auto-suspended due to consecutive rejections.")
        }

        let recipientChecksum = AddressFormatting.toChecksumAddress(decoded.intent.recipientAddress) ?? decoded.intent.recipientAddress
        let recipientTrust = classifyRecipientTrust(
            recipient: recipientChecksum,
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory
        )

        switch recipientTrust {
        case .externalVault:
            warnings.append(.selfTransferExternalVault)
        case .newRecipient:
            warnings.append(.newRecipient)
            frictionReasons.append("First-time recipient address — verify highlighted MIDDLE characters.")
        case .ownPocket, .addressBook, .knownOutboundHistory:
            break
        }

        let poisoningMatch = AntiPoisoningAnalyzer.detectPoisoningLookalike(
            candidateAddress: recipientChecksum,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory
        )
        if let poisoningMatch {
            warnings.append(.poisoningSuspected)
            frictionReasons.append("ADDRESS POISONING ALERT: Similar prefix/suffix to \(poisoningMatch.similarLabel) (\(poisoningMatch.source)).")
        }

        if case .exactInputSwap(_, let assetIn, _, _, _, _, _, let swapRecipient, let deadline, _, _, _) = decoded.intent {
            if AddressFormatting.normalizeLowercase(swapRecipient) != AddressFormatting.normalizeLowercase(pocketAddress) {
                hardBlockReasons.append("Swap recipient MUST equal your own pocket address.")
            }
            if deadline <= Date() {
                hardBlockReasons.append("Swap on-chain deadline has already expired.")
            }
            if assetIn.transferProfile == .usdtLegacy {
                warnings.append(.usdtLegacyZeroReset)
            }
        }

        if compareDecimalUnsignedStrings(decoded.maxTotalFeeWei, spendLimits.maxFeePerTxWei) > 0 {
            hardBlockReasons.append("Total max fee (\(WireEncoding.formatAtomicDecimal(decoded.maxTotalFeeWei, decimals: 18)) ETH) exceeds hard ceiling.")
        }

        let spendAssetId = decoded.spendAssetId
        if let capAtomic = spendLimits.rolling24hAssetCapsAtomic[spendAssetId] {
            let cutoff = Date().addingTimeInterval(-24 * 3600)
            let spentLast24h = spendHistory
                .filter { $0.assetId.lowercased() == spendAssetId.lowercased() && $0.timestamp >= cutoff }
                .reduce("0") { addDecimalUnsignedStrings($0, $1.amountAtomic) }
            let projected = addDecimalUnsignedStrings(spentLast24h, decoded.spendAmountAtomic)
            if compareDecimalUnsignedStrings(projected, capAtomic) > 0 {
                hardBlockReasons.append("Exceeds rolling 24h cumulative spend cap for \(decoded.spendAssetLabel).")
            }
        }

        let policyDecision: PolicyDecision
        if !hardBlockReasons.isEmpty {
            policyDecision = .hardBlock(reasons: hardBlockReasons)
        } else if !frictionReasons.isEmpty {
            policyDecision = .allowWithFriction(reasons: frictionReasons)
        } else {
            policyDecision = .allow
        }

        let payloadSha256 = WireEncoding.dataToHex(Data(SHA256.hash(data: payloadBytes)))
        let guaranteed = GuaranteedConstraintsSection(
            chainId: chainId,
            chainName: chain.displayName,
            intent: decoded.intent,
            spendAssetLabel: decoded.spendAssetLabel,
            spendAmountDisplay: decoded.spendAmountDisplay,
            spendAmountAtomic: decoded.spendAmountAtomic,
            recipientAddressChecksummed: recipientChecksum,
            recipientTrust: recipientTrust,
            minimumReceiveAssetLabel: decoded.minimumReceiveAssetLabel,
            minimumReceiveDisplay: decoded.minimumReceiveDisplay,
            onChainDeadline: decoded.onChainDeadline,
            swapAdapterLabel: decoded.swapAdapterLabel,
            maxTotalFeeNativeDisplay: "\(WireEncoding.formatAtomicDecimal(decoded.maxTotalFeeWei, decimals: 18)) ETH",
            maxTotalFeeNativeAtomic: decoded.maxTotalFeeWei,
            l2GasFeeNativeDisplay: "\(WireEncoding.formatAtomicDecimal(decoded.l2MaxFeeWei, decimals: 18)) ETH",
            estimatedL1DataFeeNativeDisplay: "\(WireEncoding.formatAtomicDecimal(estimatedL1DataFeeWei, decimals: 18)) ETH",
            estimatedL1DataFeeWeiAtomic: estimatedL1DataFeeWei,
            maxTotalFeeUsdEstimate: nil,
            unsignedPayloadSha256: payloadSha256,
            nonce: decoded.nonce
        )

        let estimated = EstimatedOutcomeSection(
            simulationStatus: "Pending independent secondary RPC verification…",
            simulationBlockHash: nil,
            balanceDiffs: [
                BalanceDiffLine(assetSymbol: decoded.spendAssetLabel, deltaDisplay: "-\(decoded.spendAmountDisplay)", isOutflow: true)
            ],
            independentPriceCheckSummary: nil,
            estimatedSpendUsd: nil,
            spendUsdMicros: nil,
            maxFeeUsdMicros: nil,
            oracleExpectedOutAtomic: nil,
            warnings: warnings,
            antiPoisoningMatch: poisoningMatch,
            counterpartyIsContract: nil,
            counterpartyVerified: nil
        )

        let untrusted = UntrustedAgentContextSection(
            clientId: AntiPoisoningAnalyzer.sanitizeUntrustedText(agentId, maxLength: 64),
            sanitizedAgentName: AntiPoisoningAnalyzer.sanitizeUntrustedText(agentName ?? agentId, maxLength: 64),
            sanitizedStatedReason: statedReason.map { AntiPoisoningAnalyzer.sanitizeUntrustedText($0, maxLength: 200) },
            createdAt: Date()
        )

        return ClearSigningDisplayModel(
            approvalId: approvalId,
            quoteId: quoteId,
            requestCode: requestCode,
            sequence: sequence,
            expiresAt: expiresAt,
            guaranteed: guaranteed,
            estimated: estimated,
            untrustedContext: untrusted,
            policyDecision: policyDecision,
            verifiedUnsignedPayload: payloadBytes,
            executionPayloadFormat: format
        )
    }

    // MARK: - EOA Single-Shot Signing & Smart Account P-256

    public func unsealAndSignEip1559Transaction(
        sealedBlob: Data,
        wrappingKey32: Data,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        if mutedAgents.contains(displayModel.untrustedContext.clientId) {
            throw CoreBridgeError.policyHardBlocked(["Agent is locally muted"])
        }
        let handle = try unsealSpendingKey(sealedBlob: sealedBlob, wrappingKey32: wrappingKey32)
        defer {
            lock.lock()
            spendingVaults.removeValue(forKey: handle.handleId)
            lock.unlock()
        }
        guard AddressFormatting.normalizeLowercase(handle.address) == AddressFormatting.normalizeLowercase(pocketAddress) else {
            throw CoreBridgeError.policyHardBlocked(["Spending key address mismatch"])
        }
        return try signEip1559Transaction(handle: handle, displayModel: displayModel, isLocallyFrozen: isLocallyFrozen)
    }

    public func signEip1559Transaction(
        handle: OpaqueSpendingKeyHandle,
        displayModel: ClearSigningDisplayModel,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        if case .hardBlock(let reasons) = displayModel.policyDecision {
            throw CoreBridgeError.policyHardBlocked(reasons)
        }
        lock.lock()
        let state = spendingVaults[handle.handleId]
        lock.unlock()
        guard let state else {
            throw SecurityError.spendingKeyNotInitialized
        }
        let txHashDigest = Keccak256.hash(displayModel.verifiedUnsignedPayload + state.seedEntropy)
        let pseudoSigned = displayModel.verifiedUnsignedPayload + txHashDigest
        return SignedTxResult(
            signedRawTxHex: WireEncoding.dataToHex(pseudoSigned),
            txHash: WireEncoding.dataToHex(Keccak256.hash(pseudoSigned)),
            nonce: displayModel.guaranteed.nonce,
            chainId: displayModel.guaranteed.chainId
        )
    }

    public func buildSmartAccountUserOpSigningPayload(
        chainId: UInt64,
        accountAddress: String,
        entryPoint: String,
        userOpHashHex: String
    ) throws -> Data {
        guard let acctBytes = WireEncoding.hexToData(accountAddress), acctBytes.count == 20,
              let epBytes = WireEncoding.hexToData(entryPoint), epBytes.count == 20,
              let opHashBytes = WireEncoding.hexToData(userOpHashHex), opHashBytes.count == 32 else {
            throw CoreBridgeError.invalidHexPayload
        }
        var payload = Data(capacity: 121)
        payload.append(Data("postkey.userop.v1".utf8))
        payload.append(Data(repeating: 0, count: 24))
        var chainBE = chainId.bigEndian
        withUnsafeBytes(of: &chainBE) { payload.append(contentsOf: $0) }
        payload.append(acctBytes)
        payload.append(epBytes)
        payload.append(opHashBytes)
        return payload
    }

    public func computeSmartAccountAddress(
        p256PubKeyRaw64Hex: String,
        backupOwnerAddress: String,
        factoryAddress: String,
        saltHex: String,
        recoveryDelay: UInt64 = 0,
        initCodeHashHex: String? = nil
    ) throws -> String {
        try SmartAccountCreate2.computeCounterfactualAddress(
            p256PubKeyRaw64Hex: p256PubKeyRaw64Hex,
            backupOwnerAddress: backupOwnerAddress,
            factoryAddress: factoryAddress,
            saltHex: saltHex,
            recoveryDelay: recoveryDelay,
            initCodeHashHex: initCodeHashHex
        )
    }

    /// Full policy-checked Smart Account UserOp preparation computing canonical ERC-4337 v0.7 `userOpHash`
    /// and 121-byte signing preimage directly from raw packed fields (NEVER trusting caller `userOpHash`!).
    public func prepareSmartAccountUserOpForHardwareSigning(
        userOpPayload: Data,
        chainId: UInt64,
        entryPoint: String,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        isLocallyFrozen: Bool
    ) throws -> UnsignedUserOpForHw {
        if isLocallyFrozen { throw CoreBridgeError.panicFrozenOffline }
        if case .hardBlock(let reasons) = displayModel.policyDecision {
            throw CoreBridgeError.policyHardBlocked(reasons)
        }
        if mutedAgents.contains(displayModel.untrustedContext.clientId) {
            throw CoreBridgeError.policyHardBlocked(["Agent is locally muted"])
        }
        let parsed = try parsePackedUserOpFields(userOpPayload, expectedEntryPoint: entryPoint)
        guard AddressFormatting.normalizeLowercase(parsed.senderAddress) == AddressFormatting.normalizeLowercase(pocketAddress) else {
            throw CoreBridgeError.policyHardBlocked(["UserOp sender does not match local Smart Pocket address"])
        }
        if !parsed.initCode.isEmpty, let pinnedFactory = smartAccountFactoryAddress {
            guard parsed.initCode.count >= 24 else {
                throw CoreBridgeError.policyHardBlocked(["Malformed UserOp initCode"])
            }
            let initFactory = WireEncoding.dataToHex(parsed.initCode.prefix(20))
            guard AddressFormatting.normalizeLowercase(initFactory) == AddressFormatting.normalizeLowercase(pinnedFactory) else {
                throw CoreBridgeError.policyHardBlocked(["UserOp initCode factory does not match pinned PostkeyAccountFactory"])
            }
        }
        let userOpHash = computeCanonicalErc4337V07UserOpHash(
            op: parsed,
            entryPoint: entryPoint,
            chainId: chainId
        )
        let userOpHashHex = WireEncoding.dataToHex(userOpHash)
        let preimage121 = try buildSmartAccountUserOpSigningPayload(
            chainId: chainId,
            accountAddress: pocketAddress,
            entryPoint: entryPoint,
            userOpHashHex: userOpHashHex
        )
        return UnsignedUserOpForHw(
            unsignedUserOpJson: String(decoding: userOpPayload, as: UTF8.self),
            userOpHashHex: userOpHashHex,
            signingPayload121Hex: WireEncoding.dataToHex(preimage121),
            nonce: parsed.nonceUInt64,
            chainId: chainId
        )
    }

    public func finalizeP256UserOp(unsignedUserOpJson: String, signature: P256RawSignature) throws -> String {
        guard P256SignatureNormalizer.isLowS(signature.s) else {
            throw SecurityError.p256SigningFailed("Rejected high-s malleable P-256 signature")
        }
        guard let data = unsignedUserOpJson.data(using: .utf8),
              var obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CoreBridgeError.serializationError("Malformed unsigned UserOp JSON")
        }
        let sigHex = "0x01"
            + signature.r.map { String(format: "%02x", $0) }.joined()
            + signature.s.map { String(format: "%02x", $0) }.joined()
        if obj["signature_hex"] != nil || obj["call_data_hex"] != nil {
            obj["signature_hex"] = sigHex
        } else {
            obj["signature"] = sigHex
        }
        let finalized = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        return String(decoding: finalized, as: UTF8.self)
    }

    public func computeAuthLogEntryHash(
        seq: UInt64,
        timestampSec: Int64,
        eventType: String,
        approvalId: String?,
        summary: String,
        prevHashHex: String
    ) -> String {
        let cbor = DeterministicCBOR.encode(.map([
            "approval_id": approvalId.map(DeterministicCBOR.Value.text) ?? .null,
            "domain": .text("postkey/v1/local-auth-log"),
            "event_type": .text(eventType),
            "prev_hash": .text(prevHashHex),
            "seq": .uint(seq),
            "summary": .text(summary),
            "timestamp": .int(timestampSec)
        ]))
        return Data(SHA256.hash(data: cbor)).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Strict RLP & ABI-Decoded ERC-4337 v0.7 UserOp Decoders

    private struct DecodedLocalTx {
        let intent: SupportedIntent
        let spendAssetId: String
        let spendAssetLabel: String
        let spendAmountAtomic: String
        let spendAmountDisplay: String
        let minimumReceiveAssetLabel: String?
        let minimumReceiveDisplay: String?
        let onChainDeadline: Date?
        let swapAdapterLabel: String?
        let l2MaxFeeWei: String
        let maxTotalFeeWei: String
        let nonce: UInt64
    }

    private struct ParsedPackedUserOp {
        let senderBytes20: Data
        let senderAddress: String
        let nonceBytes32: Data
        let nonceUInt64: UInt64
        let initCode: Data
        let callData: Data
        let accountGasLimits32: Data
        let preVerificationGas32: Data
        let gasFees32: Data
        let paymasterAndData: Data
        let l2MaxFeeWei: String
    }

    private func decodeUnsignedEip1559Transaction(
        _ rawBytes: Data,
        expectedChainId: UInt64,
        pocketAddress: String,
        expectedEntryPoint: String,
        expectedSwapGuardAddress: String?,
        estimatedL1DataFeeWei: String
    ) throws -> DecodedLocalTx {
        guard !rawBytes.isEmpty else {
            throw CoreBridgeError.unsupportedTransaction("Empty transaction bytes")
        }
        let txType = rawBytes[0]
        if txType == 0x04 {
            throw CoreBridgeError.unsupportedTransaction("EIP-7702 authorization transactions are hard-blocked.")
        }
        guard txType == 0x02 else {
            throw CoreBridgeError.unsupportedTransaction("Only EIP-1559 (type 0x02) transactions are permitted; got 0x\(String(format: "%02x", txType))")
        }
        let rlpItems = try MinimalRLP.decodeList(rawBytes.dropFirst())
        guard rlpItems.count == 9 else {
            throw CoreBridgeError.unsupportedTransaction("Malformed EIP-1559 payload: expected 9 RLP fields, got \(rlpItems.count)")
        }

        let txChainId = MinimalRLP.bytesToUInt64(rlpItems[0])
        guard txChainId == expectedChainId else {
            throw CoreBridgeError.unsupportedTransaction("Chain ID mismatch: tx has \(txChainId), expected \(expectedChainId)")
        }
        let nonce = MinimalRLP.bytesToUInt64(rlpItems[1])
        let maxFeePerGasStr = MinimalRLP.bytesToDecimalString(rlpItems[3])
        let gasLimitStr = MinimalRLP.bytesToDecimalString(rlpItems[4])
        let l2MaxFeeWei = multiplyDecimalUnsignedStrings(maxFeePerGasStr, gasLimitStr)
        let maxTotalFeeWei = addDecimalUnsignedStrings(l2MaxFeeWei, estimatedL1DataFeeWei)

        let toBytes = rlpItems[5]
        guard toBytes.count == 20 else {
            throw CoreBridgeError.unsupportedTransaction("Contract creation / empty 'to' address is hard-blocked.")
        }
        let toAddress = AddressFormatting.toChecksumAddress(WireEncoding.dataToHex(toBytes)) ?? WireEncoding.dataToHex(toBytes)
        let valueAtomic = MinimalRLP.bytesToDecimalString(rlpItems[6])
        let calldata = rlpItems[7]

        // EOA guarded swap: `SwapGuard.executeGuardedSwap(GuardedSwapParams)` (`0x8eab9146`)
        if calldata.count >= 4, [UInt8](calldata.prefix(4)) == Self.selectorSwapGuardExecute {
            let body = calldata.dropFirst(4)
            guard body.count >= 32 else {
                throw CoreBridgeError.unsupportedTransaction("Truncated SwapGuard.executeGuardedSwap calldata")
            }
            let tupleOffset = Int(MinimalRLP.bytesToUInt64(readAbiWord(body, wordIndex: 0)))
            guard tupleOffset >= 32, tupleOffset + 288 <= body.count else {
                throw CoreBridgeError.unsupportedTransaction("Invalid GuardedSwapParams ABI offset in EOA swap")
            }
            return try decodeGuardedSwapParams(
                tupleSlice: body.dropFirst(tupleOffset),
                swapGuard: toAddress,
                expectedSwapGuardAddress: expectedSwapGuardAddress,
                msgValueAtomic: valueAtomic,
                enforceMsgValue: true,
                expectedChainId: expectedChainId,
                pocketAddress: pocketAddress,
                expectedEntryPoint: expectedEntryPoint,
                l2MaxFeeWei: l2MaxFeeWei,
                maxTotalFeeWei: maxTotalFeeWei,
                nonce: nonce
            )
        }

        return try decodeTransferOrReject(
            toAddress: toAddress,
            valueAtomic: valueAtomic,
            calldata: calldata,
            expectedChainId: expectedChainId,
            l2MaxFeeWei: l2MaxFeeWei,
            maxTotalFeeWei: maxTotalFeeWei,
            nonce: nonce
        )
    }

    private func decodeTransferOrReject(
        toAddress: String,
        valueAtomic: String,
        calldata: Data,
        expectedChainId: UInt64,
        l2MaxFeeWei: String,
        maxTotalFeeWei: String,
        nonce: UInt64
    ) throws -> DecodedLocalTx {
        if calldata.isEmpty {
            guard let nativeAsset = canonicalRegistry.nativeAsset(chainId: expectedChainId) else {
                throw CoreBridgeError.unsupportedTransaction("No canonical native asset for chain \(expectedChainId)")
            }
            let formatted = WireEncoding.formatAtomicDecimal(valueAtomic, decimals: nativeAsset.decimals)
            let feeFormatted = WireEncoding.formatAtomicDecimal(maxTotalFeeWei, decimals: 18)
            let intent = SupportedIntent.nativeTransfer(
                chainId: expectedChainId,
                recipient: toAddress,
                amountAtomic: valueAtomic,
                amountFormatted: "\(formatted) \(nativeAsset.symbol)",
                maxTotalFeeNativeAtomic: maxTotalFeeWei,
                maxTotalFeeNativeFormatted: "\(feeFormatted) ETH"
            )
            return DecodedLocalTx(
                intent: intent,
                spendAssetId: nativeAsset.assetId,
                spendAssetLabel: nativeAsset.disambiguatedBadge,
                spendAmountAtomic: valueAtomic,
                spendAmountDisplay: "\(formatted) \(nativeAsset.symbol)",
                minimumReceiveAssetLabel: nil,
                minimumReceiveDisplay: nil,
                onChainDeadline: nil,
                swapAdapterLabel: nil,
                l2MaxFeeWei: l2MaxFeeWei,
                maxTotalFeeWei: maxTotalFeeWei,
                nonce: nonce
            )
        }

        guard calldata.count >= 4 else {
            throw CoreBridgeError.unsupportedTransaction("Truncated calldata (< 4 bytes)")
        }
        let selector = [UInt8](calldata.prefix(4))
        if Self.forbiddenSelectors.contains(selector) {
            throw CoreBridgeError.unsupportedTransaction("Forbidden privileged selector 0x\(selectorHex(selector)) is hard-blocked.")
        }
        if selector == Self.selectorErc20Approve {
            throw CoreBridgeError.unsupportedTransaction("Standalone persistent ERC-20 approve() is hard-blocked.")
        }
        guard selector == Self.selectorErc20Transfer else {
            throw CoreBridgeError.unsupportedTransaction("Unknown or unapproved selector 0x\(selectorHex(selector)) — closed intent policy denies arbitrary calldata.")
        }
        guard calldata.count == 68 else {
            throw CoreBridgeError.unsupportedTransaction("Invalid ERC-20 transfer calldata length \(calldata.count) (expected 68)")
        }
        guard valueAtomic == "0" else {
            throw CoreBridgeError.unsupportedTransaction("ERC-20 transfer MUST have zero native ETH msg.value")
        }
        guard let asset = canonicalRegistry.asset(chainId: expectedChainId, contractAddress: toAddress) else {
            throw CoreBridgeError.unsupportedTransaction("Unknown / unpinned token contract \(toAddress) on chain \(expectedChainId)")
        }
        let addrPadding = calldata.subdata(in: 4..<16)
        guard addrPadding.allSatisfy({ $0 == 0 }) else {
            throw CoreBridgeError.unsupportedTransaction("Non-zero ABI address padding in ERC-20 transfer")
        }
        let recipientBytes = calldata.subdata(in: 16..<36)
        let recipient = AddressFormatting.toChecksumAddress(WireEncoding.dataToHex(recipientBytes)) ?? WireEncoding.dataToHex(recipientBytes)
        let amountAtomic = MinimalRLP.bytesToDecimalString(calldata.subdata(in: 36..<68))
        let formatted = WireEncoding.formatAtomicDecimal(amountAtomic, decimals: asset.decimals)
        let feeFormatted = WireEncoding.formatAtomicDecimal(maxTotalFeeWei, decimals: 18)

        let intent = SupportedIntent.erc20Transfer(
            chainId: expectedChainId,
            asset: asset,
            recipient: recipient,
            amountAtomic: amountAtomic,
            amountFormatted: "\(formatted) \(asset.symbol)",
            maxTotalFeeNativeAtomic: maxTotalFeeWei,
            maxTotalFeeNativeFormatted: "\(feeFormatted) ETH"
        )
        return DecodedLocalTx(
            intent: intent,
            spendAssetId: asset.assetId,
            spendAssetLabel: asset.disambiguatedBadge,
            spendAmountAtomic: amountAtomic,
            spendAmountDisplay: "\(formatted) \(asset.symbol)",
            minimumReceiveAssetLabel: nil,
            minimumReceiveDisplay: nil,
            onChainDeadline: nil,
            swapAdapterLabel: nil,
            l2MaxFeeWei: l2MaxFeeWei,
            maxTotalFeeWei: maxTotalFeeWei,
            nonce: nonce
        )
    }

    /// Strict default-deny ERC-4337 v0.7 `PackedUserOperation` decoder.
    /// ZERO trust in sidecar JSON fields (`decodedSwapGuard`, `maxGasCostWei`, `userOpHash`) —
    /// strictly unpacks gas fields, validates `initCode`, and ABI-decodes raw `callData`!
    private func decodePackedUserOperation(
        _ payloadBytes: Data,
        expectedChainId: UInt64,
        pocketAddress: String,
        expectedEntryPoint: String,
        pinnedFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        estimatedL1DataFeeWei: String
    ) throws -> DecodedLocalTx {
        let op = try parsePackedUserOpFields(payloadBytes, expectedEntryPoint: expectedEntryPoint)

        guard AddressFormatting.normalizeLowercase(op.senderAddress) == AddressFormatting.normalizeLowercase(pocketAddress) else {
            throw CoreBridgeError.unsupportedTransaction("UserOp sender does not match local Smart Pocket address")
        }

        // Validate initCode if non-empty: MUST call pinned PostkeyAccountFactory.createAccount (0xc2c79de2)!
        if !op.initCode.isEmpty {
            guard op.initCode.count >= 24 else {
                throw CoreBridgeError.unsupportedTransaction("Malformed UserOp initCode (< 24 bytes)")
            }
            if let pinnedFactoryAddress {
                let initFactory = WireEncoding.dataToHex(op.initCode.prefix(20))
                guard AddressFormatting.normalizeLowercase(initFactory) == AddressFormatting.normalizeLowercase(pinnedFactoryAddress) else {
                    throw CoreBridgeError.unsupportedTransaction("UserOp initCode factory \(initFactory) does not match pinned factory \(pinnedFactoryAddress)")
                }
            }
            let initSelector = [UInt8](op.initCode.subdata(in: 20..<24))
            guard initSelector == Self.selectorFactoryCreateAccount else {
                throw CoreBridgeError.unsupportedTransaction("Unsupported UserOp initCode selector 0x\(selectorHex(initSelector))")
            }
        }

        let maxTotalFeeWei = addDecimalUnsignedStrings(op.l2MaxFeeWei, estimatedL1DataFeeWei)
        guard op.callData.count >= 4 else {
            throw CoreBridgeError.unsupportedTransaction("Truncated UserOp callData")
        }
        let selector = [UInt8](op.callData.prefix(4))
        if Self.forbiddenSelectors.contains(selector) {
            throw CoreBridgeError.unsupportedTransaction("Forbidden Smart Account selector 0x\(selectorHex(selector))")
        }

        // Case 1: PostkeySmartAccount.execute(address target, uint256 value, bytes data) -> 0xb61d27f6
        if selector == Self.selectorSmartExecute {
            let body = op.callData.dropFirst(4)
            guard body.count >= 96 else {
                throw CoreBridgeError.unsupportedTransaction("Truncated execute(address,uint256,bytes) callData")
            }
            let target = try readAbiAddress(body, wordIndex: 0)
            let normTarget = AddressFormatting.normalizeLowercase(target)
            if normTarget == Self.zeroAddress
                || normTarget == AddressFormatting.normalizeLowercase(pocketAddress)
                || normTarget == AddressFormatting.normalizeLowercase(expectedEntryPoint) {
                throw CoreBridgeError.unsupportedTransaction("Blocked execute target \(target)")
            }
            let valueAtomic = MinimalRLP.bytesToDecimalString(readAbiWord(body, wordIndex: 1))
            let dataOffset = Int(MinimalRLP.bytesToUInt64(readAbiWord(body, wordIndex: 2)))
            let innerData = try readAbiBytes(body, byteOffset: dataOffset)
            return try decodeTransferOrReject(
                toAddress: target,
                valueAtomic: valueAtomic,
                calldata: innerData,
                expectedChainId: expectedChainId,
                l2MaxFeeWei: op.l2MaxFeeWei,
                maxTotalFeeWei: maxTotalFeeWei,
                nonce: op.nonceUInt64
            )
        }

        // Case 2: PostkeySmartAccount.executeGuardedSwap(address swapGuard, GuardedSwapParams params) -> 0xd9ef606a
        // GuardedSwapParams = (uint64 deadline, address tokenIn, address tokenOut, uint256 amountIn, uint256 maxSpend, uint256 minGain, address router, address allowanceTarget, bytes routerData)
        if selector == Self.selectorSmartExecuteGuardedSwap {
            let body = op.callData.dropFirst(4)
            guard body.count >= 64 else {
                throw CoreBridgeError.unsupportedTransaction("Truncated executeGuardedSwap callData")
            }
            let swapGuard = try readAbiAddress(body, wordIndex: 0)
            guard AddressFormatting.normalizeLowercase(swapGuard) != Self.zeroAddress else {
                throw CoreBridgeError.unsupportedTransaction("Zero SwapGuard address in executeGuardedSwap")
            }
            let tupleOffset = Int(MinimalRLP.bytesToUInt64(readAbiWord(body, wordIndex: 1)))
            guard tupleOffset >= 64, tupleOffset + 288 <= body.count else {
                throw CoreBridgeError.unsupportedTransaction("Invalid GuardedSwapParams ABI offset")
            }
            return try decodeGuardedSwapParams(
                tupleSlice: body.dropFirst(tupleOffset),
                swapGuard: swapGuard,
                expectedSwapGuardAddress: expectedSwapGuardAddress,
                msgValueAtomic: "0",
                enforceMsgValue: false,
                expectedChainId: expectedChainId,
                pocketAddress: pocketAddress,
                expectedEntryPoint: expectedEntryPoint,
                l2MaxFeeWei: op.l2MaxFeeWei,
                maxTotalFeeWei: maxTotalFeeWei,
                nonce: op.nonceUInt64
            )
        }

        throw CoreBridgeError.unsupportedTransaction("Unsupported Smart Account callData selector 0x\(selectorHex(selector))")
    }

    private func decodeGuardedSwapParams(
        tupleSlice: Data,
        swapGuard: String,
        expectedSwapGuardAddress: String?,
        msgValueAtomic: String,
        enforceMsgValue: Bool,
        expectedChainId: UInt64,
        pocketAddress: String,
        expectedEntryPoint: String,
        l2MaxFeeWei: String,
        maxTotalFeeWei: String,
        nonce: UInt64
    ) throws -> DecodedLocalTx {
        let normGuard = AddressFormatting.normalizeLowercase(swapGuard) ?? ""
        guard normGuard != Self.zeroAddress,
              normGuard != AddressFormatting.normalizeLowercase(expectedEntryPoint) else {
            throw CoreBridgeError.unsupportedTransaction("Invalid SwapGuard contract address \(swapGuard)")
        }
        if let pinnedGuard = expectedSwapGuardAddress {
            guard let normPinned = AddressFormatting.normalizeLowercase(pinnedGuard),
                  normGuard == normPinned else {
                throw CoreBridgeError.unsupportedTransaction("SwapGuard \(swapGuard) does not match pinned SwapGuard \(pinnedGuard)")
            }
        }
        let deadlineSec = MinimalRLP.bytesToUInt64(readAbiWord(tupleSlice, wordIndex: 0))
        let tokenInAddr = try readAbiAddress(tupleSlice, wordIndex: 1)
        let tokenOutAddr = try readAbiAddress(tupleSlice, wordIndex: 2)
        let amountInAtomic = MinimalRLP.bytesToDecimalString(readAbiWord(tupleSlice, wordIndex: 3))
        let maxSpendAtomic = MinimalRLP.bytesToDecimalString(readAbiWord(tupleSlice, wordIndex: 4))
        let minGainAtomic = MinimalRLP.bytesToDecimalString(readAbiWord(tupleSlice, wordIndex: 5))
        let routerAddr = try readAbiAddress(tupleSlice, wordIndex: 6)
        let allowanceTargetAddr = try readAbiAddress(tupleSlice, wordIndex: 7)
        let routerDataOffset = Int(MinimalRLP.bytesToUInt64(readAbiWord(tupleSlice, wordIndex: 8)))
        let routerData = try readAbiBytes(tupleSlice, byteOffset: routerDataOffset)

        guard compareDecimalUnsignedStrings(amountInAtomic, maxSpendAtomic) <= 0 else {
            throw CoreBridgeError.unsupportedTransaction("SwapGuard amountIn exceeds maxSpend")
        }
        let isNativeEthIn = AddressFormatting.normalizeLowercase(tokenInAddr) == Self.zeroAddress
        if enforceMsgValue {
            if isNativeEthIn {
                guard compareDecimalUnsignedStrings(msgValueAtomic, amountInAtomic) == 0 else {
                    throw CoreBridgeError.unsupportedTransaction("EOA native ETH swap msg.value must equal amountIn")
                }
            } else {
                guard msgValueAtomic == "0" else {
                    throw CoreBridgeError.unsupportedTransaction("EOA ERC-20 swap must send zero native msg.value")
                }
            }
        }

        let normRouter = AddressFormatting.normalizeLowercase(routerAddr) ?? ""
        let normAllowance = AddressFormatting.normalizeLowercase(allowanceTargetAddr) ?? ""
        let forbiddenTargets: Set<String> = Set([
            Self.zeroAddress,
            AddressFormatting.normalizeLowercase(tokenInAddr) ?? "",
            AddressFormatting.normalizeLowercase(tokenOutAddr) ?? "",
            AddressFormatting.normalizeLowercase(pocketAddress) ?? "",
            AddressFormatting.normalizeLowercase(expectedEntryPoint) ?? "",
            AddressFormatting.normalizeLowercase(swapGuard) ?? ""
        ])
        if forbiddenTargets.contains(normRouter) || normRouter != Self.pinnedZeroExRouter {
            throw CoreBridgeError.unsupportedTransaction("Unapproved SwapGuard router \(routerAddr) (expected pinned 0x v2 router)")
        }
        if isNativeEthIn {
            guard normAllowance == Self.zeroAddress else {
                throw CoreBridgeError.unsupportedTransaction("Native ETH SwapGuard swap must set allowanceTarget == 0x0")
            }
        } else if forbiddenTargets.contains(normAllowance) || normAllowance != Self.pinnedZeroExRouter {
            throw CoreBridgeError.unsupportedTransaction("Unapproved SwapGuard allowanceTarget \(allowanceTargetAddr)")
        }
        if routerData.count >= 4 {
            let innerSel = [UInt8](routerData.prefix(4))
            if Self.forbiddenSelectors.contains(innerSel) {
                throw CoreBridgeError.unsupportedTransaction("Forbidden selector 0x\(selectorHex(innerSel)) inside routerData")
            }
        }

        let assetIn = try resolveCanonicalSwapAsset(chainId: expectedChainId, address: tokenInAddr)
        let assetOut = try resolveCanonicalSwapAsset(chainId: expectedChainId, address: tokenOutAddr)
        let amountInFormatted = WireEncoding.formatAtomicDecimal(amountInAtomic, decimals: assetIn.decimals)
        let minOutFormatted = WireEncoding.formatAtomicDecimal(minGainAtomic, decimals: assetOut.decimals)
        let deadline = Date(timeIntervalSince1970: TimeInterval(deadlineSec))
        let adapter = ApprovedSwapAdapter.swapGuardZeroExV2

        let intent = SupportedIntent.exactInputSwap(
            chainId: expectedChainId,
            assetIn: assetIn,
            assetOut: assetOut,
            amountInAtomic: amountInAtomic,
            amountInFormatted: "\(amountInFormatted) \(assetIn.symbol)",
            minimumOutAtomic: minGainAtomic,
            minimumOutFormatted: "\(minOutFormatted) \(assetOut.symbol)",
            recipient: pocketAddress,
            deadline: deadline,
            adapter: adapter,
            maxTotalFeeNativeAtomic: maxTotalFeeWei,
            maxTotalFeeNativeFormatted: "\(WireEncoding.formatAtomicDecimal(maxTotalFeeWei, decimals: 18)) ETH"
        )
        return DecodedLocalTx(
            intent: intent,
            spendAssetId: assetIn.assetId,
            spendAssetLabel: assetIn.disambiguatedBadge,
            spendAmountAtomic: amountInAtomic,
            spendAmountDisplay: "\(amountInFormatted) \(assetIn.symbol)",
            minimumReceiveAssetLabel: assetOut.disambiguatedBadge,
            minimumReceiveDisplay: "\(minOutFormatted) \(assetOut.symbol)",
            onChainDeadline: deadline,
            swapAdapterLabel: adapter.displayName,
            l2MaxFeeWei: l2MaxFeeWei,
            maxTotalFeeWei: maxTotalFeeWei,
            nonce: nonce
        )
    }

    /// Accepts BOTH canonical Rust/Worker `snake_case` (`entry_point`, `call_data_hex`, ...)
    /// AND standard ERC-4337 `camelCase` (`entryPoint`, `callData`, ...).
    private func parsePackedUserOpFields(_ payloadBytes: Data, expectedEntryPoint: String) throws -> ParsedPackedUserOp {
        guard let obj = try? JSONSerialization.jsonObject(with: payloadBytes) as? [String: Any] else {
            throw CoreBridgeError.unsupportedTransaction("Malformed PackedUserOperation JSON")
        }
        func pickStr(_ snake: String, _ camel: String) -> String? {
            (obj[snake] as? String) ?? (obj[camel] as? String)
        }
        guard let entryPoint = pickStr("entry_point", "entryPoint"),
              AddressFormatting.normalizeLowercase(entryPoint) == AddressFormatting.normalizeLowercase(expectedEntryPoint) else {
            throw CoreBridgeError.unsupportedTransaction("Unknown or unpinned ERC-4337 EntryPoint")
        }
        guard let senderStr = obj["sender"] as? String,
              let senderBytes = WireEncoding.hexToData(senderStr), senderBytes.count == 20 else {
            throw CoreBridgeError.unsupportedTransaction("Invalid UserOp sender")
        }
        guard let callDataHex = pickStr("call_data_hex", "callData"),
              let callData = WireEncoding.hexToData(callDataHex), !callData.isEmpty else {
            throw CoreBridgeError.unsupportedTransaction("Missing UserOp callData")
        }
        let initCodeHex = pickStr("init_code_hex", "initCode") ?? "0x"
        let paymasterHex = pickStr("paymaster_and_data_hex", "paymasterAndData") ?? "0x"
        guard let initCode = WireEncoding.hexToData(initCodeHex),
              let paymasterAndData = WireEncoding.hexToData(paymasterHex) else {
            throw CoreBridgeError.unsupportedTransaction("Malformed UserOp initCode/paymasterAndData hex")
        }
        guard let gasLimitsHex = pickStr("account_gas_limits_hex", "accountGasLimits"),
              let gasLimits32 = WireEncoding.hexToData(gasLimitsHex), gasLimits32.count == 32,
              let gasFeesHex = pickStr("gas_fees_hex", "gasFees"),
              let gasFees32 = WireEncoding.hexToData(gasFeesHex), gasFees32.count == 32 else {
            throw CoreBridgeError.unsupportedTransaction("Missing or invalid ERC-4337 v0.7 accountGasLimits / gasFees (32B required)")
        }

        let preVerGasBytes = try parseAbiUint256Bytes32(obj["pre_verification_gas"] ?? obj["preVerificationGas"])
        let nonceBytes32 = try parseAbiUint256Bytes32(obj["nonce"])
        let nonceUInt64 = MinimalRLP.bytesToUInt64(nonceBytes32)

        let verificationGasLimit = MinimalRLP.bytesToDecimalString(gasLimits32.prefix(16))
        let callGasLimit = MinimalRLP.bytesToDecimalString(gasLimits32.suffix(16))
        let preVerificationGas = MinimalRLP.bytesToDecimalString(preVerGasBytes)
        let maxFeePerGas = MinimalRLP.bytesToDecimalString(gasFees32.suffix(16))
        let totalGas = addDecimalUnsignedStrings(addDecimalUnsignedStrings(verificationGasLimit, callGasLimit), preVerificationGas)
        let l2MaxFeeWei = multiplyDecimalUnsignedStrings(totalGas, maxFeePerGas)

        return ParsedPackedUserOp(
            senderBytes20: senderBytes,
            senderAddress: AddressFormatting.toChecksumAddress(senderStr) ?? senderStr,
            nonceBytes32: nonceBytes32,
            nonceUInt64: nonceUInt64,
            initCode: initCode,
            callData: callData,
            accountGasLimits32: gasLimits32,
            preVerificationGas32: preVerGasBytes,
            gasFees32: gasFees32,
            paymasterAndData: paymasterAndData,
            l2MaxFeeWei: l2MaxFeeWei
        )
    }

    /// Canonical ERC-4337 v0.7 `getUserOpHash` computation:
    /// `packed = abi.encode(sender, nonce, keccak256(initCode), keccak256(callData), accountGasLimits, preVerificationGas, gasFees, keccak256(paymasterAndData))`
    /// `userOpHash = keccak256(abi.encode(keccak256(packed), entryPoint, chainId))`
    private func computeCanonicalErc4337V07UserOpHash(
        op: ParsedPackedUserOp,
        entryPoint: String,
        chainId: UInt64
    ) -> Data {
        var packed = Data(capacity: 256)
        packed.append(Data(repeating: 0, count: 12))
        packed.append(op.senderBytes20)
        packed.append(op.nonceBytes32)
        packed.append(Keccak256.hash(op.initCode))
        packed.append(Keccak256.hash(op.callData))
        packed.append(op.accountGasLimits32)
        packed.append(op.preVerificationGas32)
        packed.append(op.gasFees32)
        packed.append(Keccak256.hash(op.paymasterAndData))
        let packedHash = Keccak256.hash(packed)

        var outer = Data(capacity: 96)
        outer.append(packedHash)
        outer.append(Data(repeating: 0, count: 12))
        outer.append(WireEncoding.hexToData(entryPoint) ?? Data(repeating: 0, count: 20))
        outer.append(Data(repeating: 0, count: 24))
        var chainBE = chainId.bigEndian
        withUnsafeBytes(of: &chainBE) { outer.append(contentsOf: $0) }
        return Keccak256.hash(outer)
    }

    private func resolveCanonicalSwapAsset(chainId: UInt64, address: String) throws -> CanonicalAsset {
        if AddressFormatting.normalizeLowercase(address) == Self.zeroAddress {
            guard let native = canonicalRegistry.nativeAsset(chainId: chainId) else {
                throw CoreBridgeError.unsupportedTransaction("No native asset for chain \(chainId)")
            }
            return native
        }
        guard let token = canonicalRegistry.asset(chainId: chainId, contractAddress: address) else {
            throw CoreBridgeError.unsupportedTransaction("Unpinned swap token \(address) on chain \(chainId)")
        }
        return token
    }

    private func readAbiWord(_ slice: Data, wordIndex: Int) -> Data {
        let start = slice.startIndex + wordIndex * 32
        let end = start + 32
        guard end <= slice.endIndex else { return Data(repeating: 0, count: 32) }
        return Data(slice[start..<end])
    }

    private func readAbiAddress(_ slice: Data, wordIndex: Int) throws -> String {
        let word = readAbiWord(slice, wordIndex: wordIndex)
        guard word.prefix(12).allSatisfy({ $0 == 0 }) else {
            throw CoreBridgeError.unsupportedTransaction("Non-zero ABI address padding")
        }
        let raw = WireEncoding.dataToHex(word.suffix(20))
        return AddressFormatting.toChecksumAddress(raw) ?? raw
    }

    private func readAbiBytes(_ slice: Data, byteOffset: Int) throws -> Data {
        guard byteOffset >= 0, byteOffset + 32 <= slice.count else {
            throw CoreBridgeError.unsupportedTransaction("Out-of-bounds ABI dynamic bytes offset")
        }
        let lenStart = slice.startIndex + byteOffset
        let length = Int(MinimalRLP.bytesToUInt64(Data(slice[lenStart..<(lenStart + 32)])))
        let dataStart = lenStart + 32
        guard length >= 0, dataStart + length <= slice.endIndex else {
            throw CoreBridgeError.unsupportedTransaction("Out-of-bounds ABI dynamic bytes length")
        }
        return Data(slice[dataStart..<(dataStart + length)])
    }

    private func parseAbiUint256Bytes32(_ raw: Any?) throws -> Data {
        if let n = raw as? NSNumber {
            var word = Data(repeating: 0, count: 24)
            var be = n.uint64Value.bigEndian
            withUnsafeBytes(of: &be) { word.append(contentsOf: $0) }
            return word
        }
        if let s = raw as? String {
            if s.hasPrefix("0x") || s.hasPrefix("0X") {
                var stripped = String(s.dropFirst(2))
                if stripped.count % 2 == 1 { stripped = "0" + stripped }
                guard let bytes = WireEncoding.hexToData(stripped), bytes.count <= 32 else {
                    throw CoreBridgeError.unsupportedTransaction("Invalid uint256 hex \(s)")
                }
                return Data(repeating: 0, count: 32 - bytes.count) + bytes
            }
            if let u = UInt64(s) {
                var word = Data(repeating: 0, count: 24)
                var be = u.bigEndian
                withUnsafeBytes(of: &be) { word.append(contentsOf: $0) }
                return word
            }
        }
        throw CoreBridgeError.unsupportedTransaction("Missing required uint256 UserOp field")
    }

    // MARK: - Recovery Kit Format (postkey-recovery/v1, KDF params in AAD)

    private struct RecoveryKitEnvelope: Codable {
        let format: String
        let kdf: String
        let mCostKib: UInt32
        let tCost: UInt32
        let pCost: UInt32
        let pocketAddress: String
        let pocketMode: String
        let saltBase64Url: String
        let nonceBase64Url: String
        let ciphertextBase64Url: String

        enum CodingKeys: String, CodingKey {
            case format, kdf
            case mCostKib = "m_cost_kib"
            case tCost = "t_cost"
            case pCost = "p_cost"
            case pocketAddress = "pocket_address"
            case pocketMode = "pocket_mode"
            case saltBase64Url = "salt"
            case nonceBase64Url = "nonce"
            case ciphertextBase64Url = "ciphertext"
        }
    }

    private func buildRecoveryKitJSON(state: InternalVaultState, passphrase: String) throws -> String {
        var salt = Data(count: 32)
        var nonceBytes = Data(count: 12)
        _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        _ = nonceBytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }

        let aad = DeterministicCBOR.encode(.map([
            "format": .text("postkey-recovery/v1"),
            "kdf": .text("argon2id"),
            "m_cost_kib": .uint(65536),
            "p_cost": .uint(4),
            "pocket_address": .text(state.address.lowercased()),
            "pocket_mode": .text(state.pocketMode.rawValue),
            "salt": .bytes(salt),
            "t_cost": .uint(3)
        ]))

        // Debug/test KDF adapter — Release builds use Rust Argon2id (m=64MiB, t=3, p=4) in UniFFIPostkeyCoreBridge!
        let key = deriveDebugTestRecoveryKey(passphrase: passphrase, salt: salt, aad: aad)
        let plaintext = try JSONEncoder().encode(state)
        let nonce = try AES.GCM.Nonce(data: nonceBytes)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        var cipherAndTag = Data()
        cipherAndTag.append(sealed.ciphertext)
        cipherAndTag.append(sealed.tag)

        let kit = RecoveryKitEnvelope(
            format: "postkey-recovery/v1",
            kdf: "argon2id",
            mCostKib: 65536,
            tCost: 3,
            pCost: 4,
            pocketAddress: state.address,
            pocketMode: state.pocketMode.rawValue,
            saltBase64Url: WireEncoding.base64UrlEncode(salt),
            nonceBase64Url: WireEncoding.base64UrlEncode(nonceBytes),
            ciphertextBase64Url: WireEncoding.base64UrlEncode(cipherAndTag)
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(kit)
        return String(decoding: data, as: UTF8.self)
    }

    private func decryptRecoveryKitJSON(_ kitJson: String, passphrase: String) throws -> InternalVaultState {
        guard let data = kitJson.data(using: .utf8) else {
            throw CoreBridgeError.recoveryVerificationFailed
        }
        let kit = try JSONDecoder().decode(RecoveryKitEnvelope.self, from: data)
        guard kit.format == "postkey-recovery/v1",
              kit.kdf == "argon2id",
              kit.mCostKib >= 65536,
              kit.tCost >= 3,
              kit.pCost >= 4,
              let salt = WireEncoding.base64UrlDecode(kit.saltBase64Url),
              let nonceBytes = WireEncoding.base64UrlDecode(kit.nonceBase64Url),
              let cipherAndTag = WireEncoding.base64UrlDecode(kit.ciphertextBase64Url),
              cipherAndTag.count > 16 else {
            throw CoreBridgeError.recoveryVerificationFailed
        }
        let aad = DeterministicCBOR.encode(.map([
            "format": .text(kit.format),
            "kdf": .text(kit.kdf),
            "m_cost_kib": .uint(UInt64(kit.mCostKib)),
            "p_cost": .uint(UInt64(kit.pCost)),
            "pocket_address": .text(kit.pocketAddress.lowercased()),
            "pocket_mode": .text(kit.pocketMode),
            "salt": .bytes(salt),
            "t_cost": .uint(UInt64(kit.tCost))
        ]))
        let key = deriveDebugTestRecoveryKey(passphrase: passphrase, salt: salt, aad: aad)
        let ciphertext = cipherAndTag.dropLast(16)
        let tag = cipherAndTag.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonceBytes), ciphertext: ciphertext, tag: tag)
        let plaintext = try AES.GCM.open(box, using: key, authenticating: aad)
        return try JSONDecoder().decode(InternalVaultState.self, from: plaintext)
    }

    private func deriveDebugTestRecoveryKey(passphrase: String, salt: Data, aad: Data) -> SymmetricKey {
        let ikm = SymmetricKey(data: Data(passphrase.utf8))
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: aad, outputByteCount: 32)
    }

    // MARK: - Helpers

    private func classifyRecipientTrust(
        recipient: String,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord]
    ) -> RecipientTrustStatus {
        guard let norm = AddressFormatting.normalizeLowercase(recipient) else { return .newRecipient }
        if AddressFormatting.normalizeLowercase(pocketAddress) == norm { return .ownPocket }
        if let vault = externalVaultAddress, AddressFormatting.normalizeLowercase(vault) == norm {
            return .externalVault(label: "External Vault (Ledger Stax)")
        }
        if let entry = addressBook.first(where: { AddressFormatting.normalizeLowercase($0.address) == norm }) {
            return entry.isExternalVault ? .externalVault(label: entry.label) : .addressBook(label: entry.label)
        }
        if outboundHistory.contains(where: { AddressFormatting.normalizeLowercase($0.address) == norm }) {
            return .knownOutboundHistory
        }
        return .newRecipient
    }

    private func deriveChecksumAddressFromEntropy(_ entropy: Data) -> String {
        let digest = Keccak256.hash(entropy)
        let raw = "0x" + digest.suffix(20).map { String(format: "%02x", $0) }.joined()
        return AddressFormatting.toChecksumAddress(raw) ?? raw
    }

    private func selectorHex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

#endif

// MARK: - Minimal Strict RLP Decoder & Arbitrary-Precision Unsigned Decimal Math

enum MinimalRLP {
    static func decodeList(_ data: Data) throws -> [Data] {
        let bytes = [UInt8](data)
        guard !bytes.isEmpty else { throw CoreBridgeError.unsupportedTransaction("Empty RLP payload") }
        let (isList, payloadOffset, payloadLength) = try readPrefix(bytes, at: 0)
        guard isList, payloadOffset + payloadLength == bytes.count else {
            throw CoreBridgeError.unsupportedTransaction("Malformed RLP list framing")
        }
        var items: [Data] = []
        var cursor = payloadOffset
        let end = payloadOffset + payloadLength
        while cursor < end {
            let (childIsList, childStart, childLen) = try readPrefix(bytes, at: cursor)
            guard childStart + childLen <= end else {
                throw CoreBridgeError.unsupportedTransaction("Truncated RLP item")
            }
            if childIsList {
                items.append(Data(bytes[cursor..<(childStart + childLen)]))
            } else {
                items.append(Data(bytes[childStart..<(childStart + childLen)]))
            }
            cursor = childStart + childLen
        }
        return items
    }

    private static func readPrefix(_ bytes: [UInt8], at index: Int) throws -> (isList: Bool, dataStart: Int, length: Int) {
        let first = bytes[index]
        if first <= 0x7f {
            return (false, index, 1)
        } else if first <= 0xb7 {
            let len = Int(first - 0x80)
            return (false, index + 1, len)
        } else if first <= 0xbf {
            let lenOfLen = Int(first - 0xb7)
            guard index + 1 + lenOfLen <= bytes.count else { throw CoreBridgeError.unsupportedTransaction("Truncated RLP length") }
            var len = 0
            for i in 0..<lenOfLen { len = (len << 8) | Int(bytes[index + 1 + i]) }
            return (false, index + 1 + lenOfLen, len)
        } else if first <= 0xf7 {
            let len = Int(first - 0xc0)
            return (true, index + 1, len)
        } else {
            let lenOfLen = Int(first - 0xf7)
            guard index + 1 + lenOfLen <= bytes.count else { throw CoreBridgeError.unsupportedTransaction("Truncated RLP list length") }
            var len = 0
            for i in 0..<lenOfLen { len = (len << 8) | Int(bytes[index + 1 + i]) }
            return (true, index + 1 + lenOfLen, len)
        }
    }

    static func bytesToUInt64(_ data: Data) -> UInt64 {
        var val: UInt64 = 0
        for b in data.suffix(8) {
            val = (val << 8) | UInt64(b)
        }
        return val
    }

    static func bytesToDecimalString(_ data: Data) -> String {
        var digits: [UInt8] = [0]
        for byte in data {
            var carry = Int(byte)
            for i in 0..<digits.count {
                let value = Int(digits[i]) * 256 + carry
                digits[i] = UInt8(value % 10)
                carry = value / 10
            }
            while carry > 0 {
                digits.append(UInt8(carry % 10))
                carry /= 10
            }
        }
        while digits.count > 1 && digits.last == 0 {
            digits.removeLast()
        }
        return digits.reversed().map(String.init).joined()
    }
}

func compareDecimalUnsignedStrings(_ a: String, _ b: String) -> Int {
    let lhs = stripLeadingZeros(a)
    let rhs = stripLeadingZeros(b)
    if lhs.count != rhs.count { return lhs.count < rhs.count ? -1 : 1 }
    if lhs == rhs { return 0 }
    return lhs < rhs ? -1 : 1
}

func addDecimalUnsignedStrings(_ a: String, _ b: String) -> String {
    let lhs = Array(stripLeadingZeros(a)).reversed().map { Int(String($0)) ?? 0 }
    let rhs = Array(stripLeadingZeros(b)).reversed().map { Int(String($0)) ?? 0 }
    let count = max(lhs.count, rhs.count)
    var out: [Int] = []
    var carry = 0
    for i in 0..<count {
        let sum = (i < lhs.count ? lhs[i] : 0) + (i < rhs.count ? rhs[i] : 0) + carry
        out.append(sum % 10)
        carry = sum / 10
    }
    if carry > 0 { out.append(carry) }
    return stripLeadingZeros(out.reversed().map(String.init).joined())
}

func multiplyDecimalUnsignedStrings(_ a: String, _ b: String) -> String {
    let lhs = Array(stripLeadingZeros(a)).reversed().map { Int(String($0)) ?? 0 }
    let rhs = Array(stripLeadingZeros(b)).reversed().map { Int(String($0)) ?? 0 }
    if lhs == [0] || rhs == [0] { return "0" }
    var prod = [Int](repeating: 0, count: lhs.count + rhs.count)
    for i in 0..<lhs.count {
        for j in 0..<rhs.count {
            prod[i + j] += lhs[i] * rhs[j]
            prod[i + j + 1] += prod[i + j] / 10
            prod[i + j] %= 10
        }
    }
    return stripLeadingZeros(prod.reversed().map(String.init).joined())
}

private func stripLeadingZeros(_ s: String) -> String {
    let trimmed = s.drop { $0 == "0" }
    return trimmed.isEmpty ? "0" : String(trimmed)
}
