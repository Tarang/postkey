package io.postkey.android.bridge

/**
 * Opaque native handle to the hardware-protected spending key inside `PostkeyCore`.
 * Raw private key bytes NEVER cross UniFFI into Kotlin `ByteArray` or `String`.
 */
interface OpaqueSpendingKeyHandle : AutoCloseable {
    fun address(): String
    fun pocketMode(): PocketMode

    /**
     * Decodes `unsignedTxRlp` inside Rust, verifies canonical registry against pinned root pubkey,
     * evaluates ALL policy rules (`policyStateJson`, `contextJson`), and returns ONLY signed raw
     * tx bytes + tx hash if `can_sign == true`.
     */
    fun signEip1559Tx(
        unsignedTxRlp: ByteArray,
        policyStateJson: String,
        registryJson: String,
        contextJson: String
    ): SignedTxResult

    /**
     * Produces EIP-191 wallet-key Proof-of-Possession signature over canonical pairing transcript CBOR.
     */
    fun signPairingPop(transcriptCbor: ByteArray): ByteArray

    /**
     * Exports Argon2id (`m=64MiB, t=3, p=4`, KDF params authenticated in AAD) encrypted Recovery Kit JSON.
     * Caller MUST zero `passphrase` immediately after this call returns.
     */
    fun exportRecoveryKit(passphrase: CharArray): String

    /**
     * Seals the spending key inside Rust using an ephemeral 32-byte wrapping key provided by Android Keystore.
     * Caller MUST wrap `wrappingKey32` in StrongBox/TEE AES-256-GCM and zero `wrappingKey32` immediately.
     */
    fun sealForKeystore(wrappingKey32: ByteArray): ByteArray
}

/**
 * Opaque native handle to per-device `device-kem` (X-Wing) + `device-auth` (Ed25519 + ML-DSA-65).
 * Strictly separated from spending keys: never backed up, rotatable, operable without biometric spending unlock.
 */
interface OpaqueDeviceIdentityHandle : AutoCloseable {
    fun deviceId(): String
    fun publicKeys(): DevicePublicKeys
    fun kemKeyVersion(): Long

    /**
     * Rotates `device-kem` (X25519 + ML-KEM-768) in place for forward secrecy and returns updated public keys.
     */
    fun rotateKem(): DevicePublicKeys

    /**
     * Encrypt-then-Sign: Verifies Worker LAMPS composite signature (strict AND-combiner), checks
     * `expectedWorkerId` & `nowUnix <= expires_at`, THEN decapsulates X-Wing & decrypts AES-256-GCM
     * with full AAD binding.
     */
    fun decryptApprovalEnvelope(
        envelopeJson: String,
        expectedWorkerId: String,
        workerEd25519Hex: String,
        workerMldsa65Hex: String,
        nowUnix: Long
    ): DecryptedApprovalPayload

    /**
     * Signs canonical CBOR HTTP Device Auth transcript (including `path?query`) using LAMPS composite Ed25519 + ML-DSA-65.
     */
    fun signDeviceHttpRequest(
        method: String,
        pathAndQuery: String,
        bodyBytes: ByteArray,
        workerId: String,
        timestampSec: Long,
        nonce: String
    ): String

    /**
     * Signs an arbitrary canonical CBOR transcript (e.g., `postkey/v1/pair-device-confirm`) using
     * `device-auth` LAMPS composite Ed25519 + ML-DSA-65 (3373B base64url no-pad).
     */
    fun signCompositeTranscript(transcriptCbor: ByteArray): String

    /**
     * Verifies a Worker LAMPS composite Ed25519 + ML-DSA-65 signature (strict AND-combiner, fail-closed).
     */
    fun verifyWorkerSignature(
        transcriptCbor: ByteArray,
        workerEd25519Hex: String,
        workerMldsa65Hex: String,
        sigBase64Url: String
    ): Boolean

    /**
     * Seals `device-kem` + `device-auth` using an ephemeral 32-byte wrapping key protected by the
     * device-bound Keystore key (separate from the biometric spending key!).
     */
    fun sealForKeystore(wrappingKey32: ByteArray): ByteArray
}

/**
 * Opaque native handle to the deterministic phone-authoritative Rust policy & clear-signing engine.
 */
interface OpaquePolicyEngineHandle : AutoCloseable {
    fun evaluateEoaTx(
        unsignedTxRlp: ByteArray,
        contextJson: String
    ): ClearSigningDisplayModel

    fun evaluateUserOp(
        userOpJson: String,
        contextJson: String
    ): ClearSigningDisplayModel

    fun checkAddressPoisoning(candidateAddress: String, ensName: String?): PoisoningReport
    fun formatMiddleHighlightAddress(address: String): ChunkedAddressDisplayModel
    fun setPanicFreeze(frozen: Boolean, reason: String? = null, nowUnix: Long = System.currentTimeMillis() / 1000)
    fun isPanicFrozen(): Boolean
    fun setAgentMuted(agentId: String, muted: Boolean)
    fun isAgentMuted(agentId: String): Boolean
    fun recordCommittedSpend(
        chainId: Long,
        assetId: String,
        amountAtomic: String,
        usdMicros: Long?,
        recipient: String?,
        timestampSec: Long
    )
    fun exportStateJson(): String
}

/**
 * Opaque native handle to local hash-chained authorization history and Worker head verifier.
 */
interface OpaqueAuthLogHandle : AutoCloseable {
    fun appendEntry(eventInputJson: String): AuthLogEntry
    fun verifyChain(): Boolean
    fun latestHead(): AuthLogHead
    fun verifyWorkerHead(
        workerHeadJson: String,
        workerId: String,
        workerEd25519Hex: String,
        workerMldsa65Hex: String,
        lastSeenSeq: Long,
        lastSeenEventHash: String? = null
    ): Boolean
}

/**
 * Top-level UniFFI bridge contract aligned 1-for-1 with `crates/postkey-ffi/src/lib.rs` (#12, #26, #29).
 */
interface PostkeyCoreBridge {
    fun generateEoaPocketWithRecoveryKit(
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): GeneratedPocketResult

    fun createEoaPocketFromMnemonic(
        mnemonic: CharArray,
        wrappingKey32: ByteArray
    ): Pair<String, ByteArray>

    fun restoreEoaPocketFromRecoveryKit(
        kitJson: String,
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): Pair<String, ByteArray>

    fun verifyRecoveryKitRestore(
        kitJson: String,
        passphrase: CharArray,
        expectedAddress: String
    ): Boolean

    fun unsealSpendingKey(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray
    ): OpaqueSpendingKeyHandle

    /**
     * Single-shot EOA unseal + policy-check + sign + immediate Rust zeroize/drop so unlocked
     * spending key handles are never cached across operations (#26, #29).
     */
    fun unsealAndSignEip1559Tx(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray,
        unsignedTxRlp: ByteArray,
        policyStateJson: String,
        registryJson: String,
        contextJson: String
    ): SignedTxResult

    fun generateDeviceIdentity(
        deviceId: String,
        wrappingKey32: ByteArray
    ): Pair<DevicePublicKeys, ByteArray>

    fun unsealDeviceIdentity(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray
    ): OpaqueDeviceIdentityHandle

    fun createPolicyEngine(
        registryJson: String,
        policyStateJson: String
    ): OpaquePolicyEngineHandle

    fun createAuthLog(entriesJson: String? = null): OpaqueAuthLogHandle

    fun buildP256UserOpForHardwareSigning(
        userOpJson: String,
        registryJson: String,
        policyStateJson: String,
        contextJson: String
    ): UnsignedUserOpForHw

    fun finalizeP256UserOp(
        unsignedUserOpJson: String,
        rHex: String,
        sHex: String
    ): String

    /**
     * Deterministically derives counterfactual Smart Account CREATE2 address AFTER StrongBox P-256 keygen.
     */
    fun computeSmartAccountAddress(
        factoryAddress: String,
        ownerQxHex: String,
        ownerQyHex: String,
        recoveryOwnerAddress: String,
        recoveryDelaySec: Long,
        userSaltBytes32Hex: String,
        entryPointAddress: String = SmartAccountCreate2.CANONICAL_ENTRYPOINT_V07
    ): SmartAccountCreate2.DerivedSmartAccount

    fun computePairingBootstrapMac(
        macKeyBase64Url: String,
        payloadJson: String
    ): String

    fun computePairingCommitment(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String
    ): String

    /**
     * Verifies canonical token registry strictly against compile-time pinned Postkey root pubkey.
     * NEVER accepts unsigned or self-signed registries.
     */
    fun verifyCanonicalRegistry(registryJson: String): Boolean

    /**
     * Returns the signed canonical token registry JSON ONLY after verifying its composite signature
     * against the pinned Postkey root public key. Fails closed if unverified.
     */
    fun verifiedCanonicalRegistryJson(): String
}
