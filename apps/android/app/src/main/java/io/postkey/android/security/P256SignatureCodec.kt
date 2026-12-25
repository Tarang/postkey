package io.postkey.android.security

import java.math.BigInteger

/**
 * Decodes ASN.1 DER-encoded ECDSA signatures emitted by Android Keystore P-256 (`secp256r1`)
 * and normalizes `s` to strict low-`s` (`1 <= s <= N/2`) to prevent signature malleability
 * on EIP-7951 / `PostkeySmartAccount.sol`.
 */
object P256SignatureCodec {
    // secp256r1 curve order N
    val P256_N: BigInteger = BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        16
    )
    val P256_HALF_N: BigInteger = P256_N.shiftRight(1)

    fun decodeDerAndNormalizeLowS(derSignature: ByteArray): NormalizedP256Signature {
        if (derSignature.size < 8 || derSignature[0] != 0x30.toByte()) {
            throw HardwareSecurityException.P256SignatureEncodingError("Invalid DER sequence header")
        }
        var offset = 1
        val seqLenByte = derSignature[offset++].toInt() and 0xFF
        val seqLen = if ((seqLenByte and 0x80) == 0) {
            seqLenByte
        } else {
            val lenBytes = seqLenByte and 0x7F
            if (lenBytes == 0 || lenBytes > 2 || offset + lenBytes > derSignature.size) {
                throw HardwareSecurityException.P256SignatureEncodingError("Invalid DER sequence length")
            }
            var acc = 0
            repeat(lenBytes) {
                acc = (acc shl 8) or (derSignature[offset++].toInt() and 0xFF)
            }
            acc
        }
        if (offset + seqLen != derSignature.size) {
            throw HardwareSecurityException.P256SignatureEncodingError("DER length mismatch")
        }

        val (r, nextOffset) = readDerInteger(derSignature, offset)
        val (sRaw, endOffset) = readDerInteger(derSignature, nextOffset)
        if (endOffset != derSignature.size) {
            throw HardwareSecurityException.P256SignatureEncodingError("Trailing bytes after DER (r, s)")
        }

        return normalizeLowS(r, sRaw)
    }

    fun normalizeLowS(r: BigInteger, sRaw: BigInteger): NormalizedP256Signature {
        if (r <= BigInteger.ZERO || r >= P256_N) {
            throw HardwareSecurityException.P256SignatureEncodingError("ECDSA r out of range [1, N-1]")
        }
        if (sRaw <= BigInteger.ZERO || sRaw >= P256_N) {
            throw HardwareSecurityException.P256SignatureEncodingError("ECDSA s out of range [1, N-1]")
        }
        val sNormalized = if (sRaw > P256_HALF_N) P256_N.subtract(sRaw) else sRaw
        return NormalizedP256Signature(
            rHex = "0x" + toFixed32BytesHex(r),
            sHex = "0x" + toFixed32BytesHex(sNormalized)
        )
    }

    fun toFixed32BytesHex(value: BigInteger): String {
        val raw = value.toByteArray()
        val padded = ByteArray(32)
        when {
            raw.size == 32 -> System.arraycopy(raw, 0, padded, 0, 32)
            raw.size == 33 && raw[0] == 0.toByte() -> System.arraycopy(raw, 1, padded, 0, 32)
            raw.size < 32 -> System.arraycopy(raw, 0, padded, 32 - raw.size, raw.size)
            else -> throw HardwareSecurityException.P256SignatureEncodingError("Scalar exceeds 32 bytes")
        }
        return padded.joinToString("") { "%02x".format(it) }
    }

    /**
     * Builds the exact 121-byte P-256 UserOp signing preimage matching `PostkeySmartAccount.sol` (#15):
     * `abi.encodePacked("postkey.userop.v1", uint256(chainId), address(account), address(entryPoint), bytes32(userOpHash))`
     * Passed directly to StrongBox/TEE `SHA256withECDSA` (hardware computes `sha256(preimage)` and signs).
     */
    fun buildUserOpSigningPreimage(
        chainId: Long,
        accountAddress: String,
        entryPointAddress: String,
        userOpHashHex: String
    ): ByteArray {
        val domain = "postkey.userop.v1".toByteArray(Charsets.US_ASCII) // 17 bytes
        val chainBytes = hexToFixedBytes(BigInteger.valueOf(chainId).toString(16), 32) // 32 bytes
        val accountBytes = hexToFixedBytes(accountAddress, 20) // 20 bytes
        val entryPointBytes = hexToFixedBytes(entryPointAddress, 20) // 20 bytes
        val hashBytes = hexToFixedBytes(userOpHashHex, 32) // 32 bytes
        val out = ByteArray(17 + 32 + 20 + 20 + 32) // exactly 121 bytes
        var pos = 0
        System.arraycopy(domain, 0, out, pos, domain.size); pos += domain.size
        System.arraycopy(chainBytes, 0, out, pos, 32); pos += 32
        System.arraycopy(accountBytes, 0, out, pos, 20); pos += 20
        System.arraycopy(entryPointBytes, 0, out, pos, 20); pos += 20
        System.arraycopy(hashBytes, 0, out, pos, 32)
        return out
    }

    /**
     * Wire `userOp.signature` encoding (65 bytes) matching `PostkeySmartAccount.sol` (#15):
     * `0x01 || r (32B BE) || s (32B BE)` with canonical low-`s`.
     */
    fun encodeSmartAccountUserOpSignatureHex(sig: NormalizedP256Signature): String {
        val rClean = sig.rHex.removePrefix("0x").padStart(64, '0')
        val sClean = sig.sHex.removePrefix("0x").padStart(64, '0')
        return "0x01$rClean$sClean"
    }

    private fun hexToFixedBytes(hex: String, targetLen: Int): ByteArray {
        val clean = hex.trim().removePrefix("0x")
        val padded = clean.padStart(targetLen * 2, '0')
        require(padded.length == targetLen * 2) { "Hex value exceeds $targetLen bytes" }
        return ByteArray(targetLen) { i ->
            padded.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun readDerInteger(buf: ByteArray, start: Int): Pair<BigInteger, Int> {
        if (start + 2 > buf.size || buf[start] != 0x02.toByte()) {
            throw HardwareSecurityException.P256SignatureEncodingError("Expected DER INTEGER tag 0x02")
        }
        val len = buf[start + 1].toInt() and 0xFF
        val valStart = start + 2
        if (len == 0 || valStart + len > buf.size) {
            throw HardwareSecurityException.P256SignatureEncodingError("Invalid DER INTEGER length")
        }
        val bytes = buf.copyOfRange(valStart, valStart + len)
        return BigInteger(1, bytes) to (valStart + len)
    }
}
