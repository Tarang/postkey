package io.postkey.android.bridge

/**
 * Pure-Kotlin Keccak-256 (Ethereum pre-NIST padding 0x01, rate = 136 bytes) used for
 * deterministic ERC-4337 CREATE2 Smart Account address derivation and EIP-55 checksumming.
 */
object Keccak256 {
    private val RC = longArrayOf(
        0x0000000000000001L, 0x0000000000008082L, -0x7fffffffffff7f76L, -0x7fffffff7fff8000L,
        0x000000000000808bL, 0x0000000080000001L, -0x7fffffff7fff7f7fL, -0x7fffffffffff7ff7L,
        0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, -0x7fffffffffffff75L, -0x7fffffffffff7f77L, -0x7fffffffffff7ffdL,
        -0x7fffffffffff7ffeL, -0x7fffffffffffff80L, 0x000000000000800aL, -0x7fffffff7ffffff6L,
        -0x7fffffff7fff7f7fL, -0x7fffffffffff7f80L, 0x0000000080000001L, -0x7fffffff7fff7ff8L
    )

    private val ROT = intArrayOf(
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    )

    private const val RATE_BYTES = 136

    fun hash(input: ByteArray): ByteArray {
        val state = LongArray(25)
        var offset = 0
        while (offset + RATE_BYTES <= input.size) {
            xorBlock(state, input, offset, RATE_BYTES)
            keccakF1600(state)
            offset += RATE_BYTES
        }

        val lastBlock = ByteArray(RATE_BYTES)
        val remaining = input.size - offset
        if (remaining > 0) {
            System.arraycopy(input, offset, lastBlock, 0, remaining)
        }
        // Keccak-256 domain padding: 0x01 ... 0x80
        lastBlock[remaining] = (lastBlock[remaining].toInt() or 0x01).toByte()
        lastBlock[RATE_BYTES - 1] = (lastBlock[RATE_BYTES - 1].toInt() or 0x80).toByte()

        xorBlock(state, lastBlock, 0, RATE_BYTES)
        keccakF1600(state)

        val out = ByteArray(32)
        for (i in 0 until 4) {
            val lane = state[i]
            for (b in 0 until 8) {
                out[i * 8 + b] = ((lane ushr (b * 8)) and 0xFFL).toByte()
            }
        }
        return out
    }

    private fun xorBlock(state: LongArray, block: ByteArray, offset: Int, len: Int) {
        val lanes = len / 8
        for (i in 0 until lanes) {
            val base = offset + i * 8
            var v = 0L
            for (b in 0 until 8) {
                v = v or ((block[base + b].toLong() and 0xFFL) shl (b * 8))
            }
            state[i] = state[i] xor v
        }
    }

    private fun keccakF1600(a: LongArray) {
        val c = LongArray(5)
        val d = LongArray(5)
        val b = LongArray(25)
        for (round in 0 until 24) {
            // Theta
            for (x in 0 until 5) {
                c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
            }
            for (x in 0 until 5) {
                d[x] = c[(x + 4) % 5] xor java.lang.Long.rotateLeft(c[(x + 1) % 5], 1)
            }
            for (i in 0 until 25) {
                a[i] = a[i] xor d[i % 5]
            }
            // Rho and Pi
            for (x in 0 until 5) {
                for (y in 0 until 5) {
                    val idx = x + 5 * y
                    val nx = y
                    val ny = (2 * x + 3 * y) % 5
                    b[nx + 5 * ny] = java.lang.Long.rotateLeft(a[idx], ROT[idx])
                }
            }
            // Chi
            for (y in 0 until 5) {
                val base = 5 * y
                for (x in 0 until 5) {
                    a[base + x] = b[base + x] xor (b[base + (x + 1) % 5].inv() and b[base + (x + 2) % 5])
                }
            }
            // Iota
            a[0] = a[0] xor RC[round]
        }
    }

    fun toChecksumEvmAddress(address20: ByteArray): String {
        require(address20.size == 20) { "EVM address must be 20 bytes" }
        val lowerHex = address20.joinToString("") { "%02x".format(it) }
        val hashHex = hash(lowerHex.toByteArray(Charsets.US_ASCII)).joinToString("") { "%02x".format(it) }
        val sb = StringBuilder(42).append("0x")
        for (i in 0 until 40) {
            val ch = lowerHex[i]
            val nibble = Character.digit(hashHex[i], 16)
            sb.append(if (ch in 'a'..'f' && nibble >= 8) ch.uppercaseChar() else ch)
        }
        return sb.toString()
    }
}
