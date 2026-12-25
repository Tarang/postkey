package io.postkey.android.bridge

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64

/**
 * Strict RFC 8949 §4.2 Deterministic CBOR encoder (no floats, shortest-length integers,
 * definite-length collections, map keys sorted by bytewise lexicographic order of their
 * CBOR-encoded bytes) matching `crates/postkey-types` and `worker/src/crypto/cbor.ts` byte-for-byte.
 */
object DeterministicCbor {

    sealed class Value {
        data class UInt(val v: Long) : Value() {
            init {
                require(v >= 0L) { "UInt must be non-negative" }
            }
        }

        data class Bytes(val v: ByteArray) : Value()
        data class Text(val v: String) : Value()
        data class Bool(val v: Boolean) : Value()
        data object Null : Value()
        data class Array(val items: List<Value>) : Value()
        data class Map(val entries: kotlin.collections.Map<String, Value>) : Value()
    }

    fun encode(value: Value): ByteArray {
        val out = ByteArrayOutputStream()
        writeValue(out, value)
        return out.toByteArray()
    }

    fun encodeMap(entries: Map<String, Value>): ByteArray = encode(Value.Map(entries))

    /**
     * Exact Worker public-key fingerprint matching `worker/src/crypto/pq.ts:computeWorkerPubFingerprint`:
     * `base64url_nopad(SHA-256(cbor_det({ domain: "postkey/v1/worker-pub-fingerprint", ed25519: bytes, ml_dsa_65: bytes })))`
     */
    fun computeWorkerPubFingerprint(
        ed25519PubBytes: ByteArray,
        mldsa65PubBytes: ByteArray
    ): String {
        val cbor = encodeMap(
            mapOf(
                "domain" to Value.Text("postkey/v1/worker-pub-fingerprint"),
                "ed25519" to Value.Bytes(ed25519PubBytes),
                "ml_dsa_65" to Value.Bytes(mldsa65PubBytes)
            )
        )
        val digest = MessageDigest.getInstance("SHA-256").digest(cbor)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    /**
     * Constant-time verification that Worker's returned public keys match the QR `worker_pub_fingerprint`.
     * Prevents MITM key-substitution during pairing!
     */
    fun verifyWorkerPubFingerprintConstantTime(
        expectedFingerprint: String,
        ed25519PubBytes: ByteArray,
        mldsa65PubBytes: ByteArray
    ): Boolean {
        val computed = computeWorkerPubFingerprint(ed25519PubBytes, mldsa65PubBytes)
        return MessageDigest.isEqual(
            computed.toByteArray(Charsets.UTF_8),
            expectedFingerprint.trim().toByteArray(Charsets.UTF_8)
        )
    }

    /**
     * Exact canonical CBOR transcript signed by Worker during `POST /v1/device/pair/challenge`
     * matching `worker/src/do/coordinator.ts` byte-for-byte.
     */
    fun buildPairingWorkerChallengeTranscriptCbor(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        expiresAt: Long,
        deviceAuthPubEd25519: ByteArray,
        deviceAuthPubMldsa65: ByteArray,
        deviceKemPubX25519: ByteArray,
        deviceKemPubMlkem768: ByteArray,
        pocketAddress: String,
        pocketMode: PocketMode,
        pocketPubKey: ByteArray
    ): ByteArray {
        val modeStr = if (pocketMode == PocketMode.EOA) "eoa" else "smart_account"
        val pubBundleCbor = encodeMap(
            mapOf(
                "device_auth_pub_ed25519" to Value.Bytes(deviceAuthPubEd25519),
                "device_auth_pub_mldsa65" to Value.Bytes(deviceAuthPubMldsa65),
                "device_kem_pub_mlkem768" to Value.Bytes(deviceKemPubMlkem768),
                "device_kem_pub_x25519" to Value.Bytes(deviceKemPubX25519),
                "pocket_address" to Value.Text(pocketAddress.trim().lowercase()),
                "pocket_mode" to Value.Text(modeStr),
                "pocket_pub_key" to Value.Bytes(pocketPubKey)
            )
        )
        val pubBundleSha256 = MessageDigest.getInstance("SHA-256").digest(pubBundleCbor)
        return encodeMap(
            mapOf(
                "device_id" to Value.Text(deviceId),
                "device_pub_bundle_sha256" to Value.Bytes(pubBundleSha256),
                "domain" to Value.Text("postkey/v1/pair-worker-challenge"),
                "expires_at" to Value.UInt(expiresAt),
                "pairing_nonce" to Value.Text(pairingNonce),
                "version" to Value.Text("postkey/v1"),
                "worker_challenge_nonce" to Value.Text(workerChallengeNonce),
                "worker_id" to Value.Text(workerId)
            )
        )
    }

    /**
     * Exact canonical CBOR transcript signed by `device-auth` during `POST /v1/device/pair/confirm`
     * matching `worker/src/do/coordinator.ts` byte-for-byte.
     */
    fun buildPairingDeviceConfirmTranscriptCbor(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String,
        pocketMode: PocketMode
    ): ByteArray {
        val modeStr = if (pocketMode == PocketMode.EOA) "eoa" else "smart_account"
        return encodeMap(
            mapOf(
                "device_id" to Value.Text(deviceId),
                "domain" to Value.Text("postkey/v1/pair-device-confirm"),
                "pairing_nonce" to Value.Text(pairingNonce),
                "pocket_address" to Value.Text(pocketAddress.trim().lowercase()),
                "pocket_mode" to Value.Text(modeStr),
                "version" to Value.Text("postkey/v1"),
                "worker_challenge_nonce" to Value.Text(workerChallengeNonce),
                "worker_id" to Value.Text(workerId)
            )
        )
    }

    /**
     * Exact canonical CBOR wallet Proof-of-Possession transcript matching `worker/src/crypto/pq.ts`
     * and `crates/postkey-types/src/wire.rs` byte-for-byte.
     */
    fun buildPairingPopTranscriptCbor(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String,
        pocketMode: PocketMode,
        factoryAddress: String? = null,
        backupOwnerAddress: String? = null,
        recoveryDelaySec: Long? = null,
        accountSaltHex: String? = null
    ): ByteArray {
        val modeStr = if (pocketMode == PocketMode.EOA) "eoa" else "smart_account"
        val fields = linkedMapOf<String, Value>(
            "device_id" to Value.Text(deviceId),
            "domain" to Value.Text("postkey/v1/pair-pop"),
            "pairing_nonce" to Value.Text(pairingNonce),
            "pocket_address" to Value.Text(pocketAddress.trim().lowercase()),
            "pocket_mode" to Value.Text(modeStr),
            "worker_challenge_nonce" to Value.Text(workerChallengeNonce),
            "worker_id" to Value.Text(workerId)
        )
        if (pocketMode == PocketMode.SMART_ACCOUNT) {
            factoryAddress?.takeIf { it.isNotBlank() }?.let {
                fields["factory_address"] = Value.Text(it.trim().lowercase())
            }
            backupOwnerAddress?.takeIf { it.isNotBlank() }?.let {
                fields["backup_owner"] = Value.Text(it.trim().lowercase())
            }
            recoveryDelaySec?.let {
                fields["recovery_delay"] = Value.UInt(it)
            }
            accountSaltHex?.takeIf { it.isNotBlank() }?.let {
                fields["account_salt"] = Value.Text(it.trim().lowercase())
            }
        }
        return encodeMap(fields)
    }

    /**
     * Exact canonical CBOR event-head transcript matching `crates/postkey-signer/src/auth_log.rs`
     * and Worker `WalletCoordinatorDO`.
     */
    fun buildEventHeadTranscriptCbor(
        workerId: String,
        seq: Long,
        eventHash: String
    ): ByteArray = encodeMap(
        mapOf(
            "domain" to Value.Text("postkey/v1/event-head"),
            "event_hash" to Value.Text(eventHash),
            "seq" to Value.UInt(seq),
            "version" to Value.Text("postkey/v1"),
            "worker_id" to Value.Text(workerId)
        )
    )

    /**
     * Exact 6-digit pairing commitment code (`XXX-XXX`) matching `crates/postkey-signer/src/pairing.rs`
     * and `worker/src/crypto/pq.ts` byte-for-byte.
     */
    fun computePairingCommitmentCode(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String
    ): String {
        val cbor = encodeMap(
            mapOf(
                "device_id" to Value.Text(deviceId),
                "domain" to Value.Text("postkey/v1/pair-commitment"),
                "pairing_nonce" to Value.Text(pairingNonce),
                "pocket_address" to Value.Text(pocketAddress.trim().lowercase()),
                "worker_challenge_nonce" to Value.Text(workerChallengeNonce),
                "worker_id" to Value.Text(workerId)
            )
        )
        val digest = MessageDigest.getInstance("SHA-256").digest(cbor)
        val raw = ((digest[0].toInt() and 0xFF) shl 16) or
            ((digest[1].toInt() and 0xFF) shl 8) or
            (digest[2].toInt() and 0xFF)
        val num = raw % 1_000_000
        return "%03d-%03d".format(num / 1000, num % 1000)
    }

    private fun writeValue(out: ByteArrayOutputStream, value: Value) {
        when (value) {
            is Value.UInt -> writeMajorAndArg(out, 0, value.v)
            is Value.Bytes -> {
                writeMajorAndArg(out, 2, value.v.size.toLong())
                out.write(value.v)
            }
            is Value.Text -> {
                val utf8 = value.v.toByteArray(Charsets.UTF_8)
                writeMajorAndArg(out, 3, utf8.size.toLong())
                out.write(utf8)
            }
            is Value.Array -> {
                writeMajorAndArg(out, 4, value.items.size.toLong())
                for (item in value.items) writeValue(out, item)
            }
            is Value.Map -> {
                // RFC 8949 §4.2.1: sort map keys by bytewise lexicographic order of CBOR-encoded keys
                val encodedKeys = value.entries.map { (k, v) ->
                    val kb = encode(Value.Text(k))
                    kb to v
                }.sortedWith { a, b -> compareUnsignedBytes(a.first, b.first) }
                writeMajorAndArg(out, 5, encodedKeys.size.toLong())
                for ((kb, v) in encodedKeys) {
                    out.write(kb)
                    writeValue(out, v)
                }
            }
            is Value.Bool -> out.write(if (value.v) 0xF5 else 0xF4)
            Value.Null -> out.write(0xF6)
        }
    }

    private fun writeMajorAndArg(out: ByteArrayOutputStream, major: Int, arg: Long) {
        val majorBits = major shl 5
        when {
            arg < 24L -> out.write(majorBits or arg.toInt())
            arg <= 0xFFL -> {
                out.write(majorBits or 24)
                out.write(arg.toInt() and 0xFF)
            }
            arg <= 0xFFFFL -> {
                out.write(majorBits or 25)
                out.write(((arg shr 8) and 0xFF).toInt())
                out.write((arg and 0xFF).toInt())
            }
            arg <= 0xFFFF_FFFFL -> {
                out.write(majorBits or 26)
                out.write(((arg shr 24) and 0xFF).toInt())
                out.write(((arg shr 16) and 0xFF).toInt())
                out.write(((arg shr 8) and 0xFF).toInt())
                out.write((arg and 0xFF).toInt())
            }
            else -> {
                out.write(majorBits or 27)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((arg shr shift) and 0xFF).toInt())
                }
            }
        }
    }

    private fun compareUnsignedBytes(a: ByteArray, b: ByteArray): Int {
        val min = minOf(a.size, b.size)
        for (i in 0 until min) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }
}
