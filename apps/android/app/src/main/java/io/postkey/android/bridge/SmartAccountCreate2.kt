package io.postkey.android.bridge

import java.math.BigInteger

/**
 * Deterministic ERC-4337 v0.7 `PostkeyAccountFactory` CREATE2 address derivation matching
 * `contracts/abi/postkey-contracts.v1.json` (#15 & #18) byte-for-byte.
 *
 * Security invariants:
 * - Verifies `keccak256(PostkeySmartAccount.creationCode)` against the compile-time pinned
 *   `PINNED_ACCOUNT_CREATION_CODE_HASH` (`0x5e2a77c9...`).
 * - Rejects zero addresses, placeholder factory addresses (`0x...F4C7`, `0x...FACA`),
 *   `recoveryDelaySec > 30 days`, and non-bytes32 salts.
 * - Derived AFTER hardware P-256 `(ownerQx, ownerQy)` keygen — never trusts an unverified
 *   user-supplied Smart Account address!
 */
object SmartAccountCreate2 {
    const val CANONICAL_ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    const val PINNED_ACCOUNT_CREATION_CODE_HASH =
        "0x5e2a77c9e796f00b4768c8bbf0083ecd591e9fdb51cdc8d8edb61b9292c53ae5"
    const val MAX_RECOVERY_DELAY_SEC = 30L * 24L * 60L * 60L // 30 days (2,592,000s)

    private const val ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
    private val FORBIDDEN_PLACEHOLDER_FACTORIES = setOf(
        ZERO_ADDRESS,
        "0x000000000000000000000000000000000000f4c7",
        "0x000000000000000000000000000000000000faca"
    )
    private val BYTES32_HEX_REGEX = Regex("^0x[0-9a-fA-F]{64}$")

    data class DerivedSmartAccount(
        val predictedAddress: String,
        val create2SaltHex: String,
        val initCodeHashHex: String
    )

    fun validateFactoryAddress(factoryAddress: String): String {
        val clean = factoryAddress.trim()
        require(AntiPoisoningFormatter.isValidEvmAddress(clean)) {
            "Invalid PostkeyAccountFactory address: '$factoryAddress'"
        }
        require(!FORBIDDEN_PLACEHOLDER_FACTORIES.contains(clean.lowercase())) {
            "Placeholder or zero factory address is forbidden: '$factoryAddress'"
        }
        return clean
    }

    fun validateAccountSaltBytes32(saltHex: String): String {
        val clean = saltHex.trim()
        require(BYTES32_HEX_REGEX.matches(clean)) {
            "Account salt must be a 32-byte hex string (0x + 64 hex chars), got '$saltHex'"
        }
        return clean.lowercase()
    }

    fun validateRecoveryDelay(recoveryDelaySec: Long) {
        require(recoveryDelaySec in 0L..MAX_RECOVERY_DELAY_SEC) {
            "Recovery delay must be in [0, $MAX_RECOVERY_DELAY_SEC] seconds"
        }
    }

    /**
     * Computes `create2Salt`, `initCodeHash`, and EIP-55 checksummed counterfactual Smart Account address
     * matching `contracts/abi/postkey-contracts.v1.json` golden vector `0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1`.
     */
    fun deriveCounterfactualAccount(
        creationCodeHex: String,
        factoryAddress: String,
        ownerQxHex: String,
        ownerQyHex: String,
        recoveryOwnerAddress: String,
        recoveryDelaySec: Long,
        userSaltBytes32Hex: String,
        entryPointAddress: String = CANONICAL_ENTRYPOINT_V07
    ): DerivedSmartAccount {
        val validFactory = validateFactoryAddress(factoryAddress)
        val validSalt = validateAccountSaltBytes32(userSaltBytes32Hex)
        validateRecoveryDelay(recoveryDelaySec)
        require(
            AntiPoisoningFormatter.isValidEvmAddress(recoveryOwnerAddress) &&
                !recoveryOwnerAddress.trim().equals(ZERO_ADDRESS, ignoreCase = true)
        ) { "Invalid non-zero recovery owner address" }
        require(AntiPoisoningFormatter.isValidEvmAddress(entryPointAddress)) {
            "Invalid EntryPoint address"
        }

        val creationCode = decodeHex(creationCodeHex)
        val actualCodeHash = "0x" + Keccak256.hash(creationCode).toHex()
        require(actualCodeHash.equals(PINNED_ACCOUNT_CREATION_CODE_HASH, ignoreCase = true)) {
            "PostkeySmartAccount creationCode hash mismatch: expected $PINNED_ACCOUNT_CREATION_CODE_HASH, got $actualCodeHash"
        }

        val qx32 = hexToFixed32(ownerQxHex)
        val qy32 = hexToFixed32(ownerQyHex)
        val recoveryOwnerWord = addressToAbiWord32(recoveryOwnerAddress)
        val delayWord = uint64ToAbiWord32(recoveryDelaySec)
        val userSaltWord = hexToFixed32(validSalt)
        val entryPointWord = addressToAbiWord32(entryPointAddress)

        // create2Salt = keccak256(abi.encode(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt))
        val saltPreimage = concat(qx32, qy32, recoveryOwnerWord, delayWord, userSaltWord)
        val create2Salt = Keccak256.hash(saltPreimage)

        // initCode = creationCode || abi.encode(entryPoint, ownerQx, ownerQy, recoveryOwner, recoveryDelay)
        val ctorArgs = concat(entryPointWord, qx32, qy32, recoveryOwnerWord, delayWord)
        val initCode = concat(creationCode, ctorArgs)
        val initCodeHash = Keccak256.hash(initCode)

        // address = keccak256(0xff || factory(20B) || create2Salt(32B) || initCodeHash(32B))[12:]
        val factory20 = decodeHex(validFactory)
        val create2Preimage = concat(byteArrayOf(0xff.toByte()), factory20, create2Salt, initCodeHash)
        val addrHash = Keccak256.hash(create2Preimage)
        val addr20 = addrHash.copyOfRange(12, 32)
        val checksummed = Keccak256.toChecksumEvmAddress(addr20)

        return DerivedSmartAccount(
            predictedAddress = checksummed,
            create2SaltHex = "0x" + create2Salt.toHex(),
            initCodeHashHex = "0x" + initCodeHash.toHex()
        )
    }

    private fun addressToAbiWord32(address: String): ByteArray {
        val raw20 = decodeHex(address)
        require(raw20.size == 20) { "Expected 20-byte EVM address" }
        val word = ByteArray(32)
        System.arraycopy(raw20, 0, word, 12, 20)
        return word
    }

    private fun uint64ToAbiWord32(value: Long): ByteArray {
        val bytes = BigInteger.valueOf(value).toByteArray()
        val word = ByteArray(32)
        val srcOff = if (bytes.size > 1 && bytes[0] == 0.toByte()) 1 else 0
        val len = bytes.size - srcOff
        System.arraycopy(bytes, srcOff, word, 32 - len, len)
        return word
    }

    private fun hexToFixed32(hex: String): ByteArray {
        val clean = hex.trim().removePrefix("0x").padStart(64, '0')
        require(clean.length == 64) { "Expected 32-byte hex value" }
        return decodeHex(clean)
    }

    private fun decodeHex(hex: String): ByteArray {
        val clean = hex.trim().removePrefix("0x")
        require(clean.length % 2 == 0) { "Odd hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, pos, p.size)
            pos += p.size
        }
        return out
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
