package io.postkey.android.bridge

import java.text.Normalizer

/**
 * Phone-authoritative anti-address-poisoning & clear-signing address formatter (DESIGN.md §5.2).
 *
 * Security invariants:
 * 1. NEVER asks the user to verify only the last 6 characters (which poisoners trivially grind).
 *    Instead displays the FULL 42-char address in 4-char chunks and highlights the MIDDLE 24 hex characters.
 * 2. Compares candidate recipients ONLY against:
 *    - local Address Book entries,
 *    - user's configured External Vault / Ledger Stax address, and
 *    - user's own verified OUTBOUND transfer history.
 *    NEVER compares against incoming dust transfers!
 * 3. Detects Unicode / non-ASCII / mixed-script / punycode / Unicode Tag smuggling / BiDi /
 *    variation selector / alert-emoji homoglyphs & spoofing in untrusted strings & ENS names.
 */
object AntiPoisoningFormatter {

    private val EVM_ADDR_REGEX = Regex("^0x[0-9a-fA-F]{40}$")
    private val ANSI_ESCAPE_REGEX = Regex("\u001B\\[[;\\d]*[ -/]*[@-~]")

    data class TrustedAddressReference(
        val label: String,
        val address: String,
        val source: ReferenceSource
    )

    enum class ReferenceSource {
        ADDRESS_BOOK,
        EXTERNAL_VAULT,
        OUTBOUND_HISTORY
    }

    fun isValidEvmAddress(address: String): Boolean = EVM_ADDR_REGEX.matches(address.trim())

    /**
     * Splits a 42-char 0x EVM address into 10 chunks of 4 hex characters:
     * - Prefix: `0x` + first 2 chunks (8 hex chars)
     * - Middle Highlighted: chunks 2..7 (24 hex chars — the ungrindable middle region!)
     * - Suffix: last 2 chunks (8 hex chars)
     */
    fun formatMiddleHighlightAddress(address: String): ChunkedAddressDisplayModel {
        val trimmed = address.trim()
        require(isValidEvmAddress(trimmed)) { "Invalid EVM address: expected 0x + 40 hex chars" }
        val body = trimmed.substring(2)
        val chunks = body.chunked(4) // exactly 10 chunks of 4 hex chars
        val prefix = "0x${chunks[0]} ${chunks[1]}"
        val middle = chunks.subList(2, 8) // 6 chunks = 24 middle hex chars
        val suffix = "${chunks[8]} ${chunks[9]}"
        return ChunkedAddressDisplayModel(
            fullAddress = trimmed,
            prefixSegment = prefix,
            middleHighlightedChunks = middle,
            suffixSegment = suffix,
            allChunks = chunks
        )
    }

    /**
     * Checks a candidate recipient against ONLY trusted outbound references (address book,
     * external vault, and outbound history — strictly excluding incoming dust spam) plus
     * homoglyph/punycode checks on any ENS name.
     */
    fun checkAddressPoisoning(
        candidateAddress: String,
        ensName: String? = null,
        trustedReferences: List<TrustedAddressReference>
    ): PoisoningReport {
        val normalizedCandidate = candidateAddress.trim().lowercase()
        val homoglyphHit = ensName?.let { hasSuspiciousHomoglyph(it) } ?: false

        if (!isValidEvmAddress(normalizedCandidate)) {
            return PoisoningReport(
                isSuspicious = true,
                homoglyphDetected = homoglyphHit,
                details = "Recipient address format is invalid"
            )
        }

        val exactMatch = trustedReferences.firstOrNull {
            it.address.trim().lowercase() == normalizedCandidate
        }
        if (exactMatch != null) {
            return PoisoningReport(
                isSuspicious = homoglyphHit,
                matchedReferenceLabel = exactMatch.label,
                matchedReferenceAddress = exactMatch.address,
                homoglyphDetected = homoglyphHit,
                details = if (homoglyphHit) "ENS name contains suspicious Unicode/homoglyph characters" else null
            )
        }

        val candBody = normalizedCandidate.removePrefix("0x")
        for (ref in trustedReferences) {
            val refNorm = ref.address.trim().lowercase()
            if (!isValidEvmAddress(refNorm)) continue
            val refBody = refNorm.removePrefix("0x")

            val leadingMatch = commonPrefixLength(candBody, refBody)
            val trailingMatch = commonSuffixLength(candBody, refBody)

            val looksPoisoned =
                (leadingMatch >= 4 && trailingMatch >= 4) ||
                    (leadingMatch >= 2 && trailingMatch >= 6) ||
                    (leadingMatch >= 6 && trailingMatch >= 2)

            if (looksPoisoned) {
                return PoisoningReport(
                    isSuspicious = true,
                    matchedReferenceLabel = ref.label,
                    matchedReferenceAddress = ref.address,
                    homoglyphDetected = homoglyphHit,
                    details = "Address mimics ${ref.label} ($leadingMatch leading / $trailingMatch trailing hex chars match, middle differs!)"
                )
            }
        }

        return PoisoningReport(
            isSuspicious = homoglyphHit,
            homoglyphDetected = homoglyphHit,
            details = if (homoglyphHit) "ENS name contains suspicious Unicode/punycode homoglyph characters" else null
        )
    }

    /**
     * Detects non-ASCII characters, punycode (`xn--`), invisible zero-width/BiDi controls,
     * Unicode Tag smuggling (`U+E0000..U+E007F`), variation selectors, soft hyphens, alert emojis,
     * or NFKC normalization changes.
     */
    fun hasSuspiciousHomoglyph(name: String): Boolean {
        if (name.isBlank()) return false
        val lowered = name.lowercase()
        if (lowered.contains("xn--")) return true
        if (Normalizer.normalize(name, Normalizer.Form.NFKC) != name) return true
        var idx = 0
        while (idx < name.length) {
            val cp = name.codePointAt(idx)
            idx += Character.charCount(cp)
            if (cp > 0x7F || isDangerousOrSpoofingCodePoint(cp)) return true
        }
        return false
    }

    /**
     * Sanitizes untrusted agent / OAuth strings (`stated_reason`, agent labels, client names, hosts)
     * stripping ANSI escapes, control chars, BiDi overrides/isolates, Unicode Tag smuggling
     * (`U+E0000..U+E007F`), soft hyphens (`U+00AD`), combining grapheme joiners (`U+034F`),
     * word joiners (`U+2060`), Mongolian vowel separator (`U+180E`), variation selectors, and
     * alert/shield spoofing emojis (`✅`, `🔒`, `🛡`, `⚠`, `🟢`, `🚨`, etc.).
     */
    fun sanitizeUntrustedText(raw: String, maxLength: Int = 180): String {
        val noAnsi = ANSI_ESCAPE_REGEX.replace(raw, "")
        val sb = StringBuilder(noAnsi.length)
        var idx = 0
        while (idx < noAnsi.length) {
            val cp = noAnsi.codePointAt(idx)
            idx += Character.charCount(cp)
            when {
                isDangerousOrSpoofingCodePoint(cp) -> sb.append(' ')
                Character.isISOControl(cp) || cp == '\n'.code || cp == '\r'.code || cp == '\t'.code -> sb.append(' ')
                else -> sb.appendCodePoint(cp)
            }
        }
        val collapsed = sb.toString().replace(Regex("\\s+"), " ").trim()
        return if (collapsed.length <= maxLength) {
            collapsed
        } else {
            collapsed.substring(0, maxLength - 1).trimEnd() + "…"
        }
    }

    private fun isDangerousOrSpoofingCodePoint(cp: Int): Boolean {
        val type = Character.getType(cp)
        return type == Character.CONTROL.toInt() ||
            type == Character.FORMAT.toInt() ||
            cp == 0x00AD || // Soft hyphen
            cp == 0x034F || // Combining grapheme joiner
            cp == 0x180E || // Mongolian vowel separator
            cp == 0x2060 || // Word joiner
            cp == 0xFEFF || // BOM / ZWNBSP
            cp in 0x200B..0x200F || // Zero-width & directional marks
            cp in 0x202A..0x202E || // BiDi embeddings & overrides (RLO, LRO, etc.)
            cp in 0x2066..0x2069 || // BiDi isolates
            cp in 0xFE00..0xFE0F || // Variation selectors
            cp in 0xE0000..0xE007F || // Unicode Tag smuggling block
            cp in 0xE0100..0xE01EF || // Variation selectors supplement
            cp in 0x2600..0x27BF || // Misc symbols & dingbats (⚠, ✅, ❌, etc.)
            cp in 0x1F300..0x1FAFF // Pictographs / emojis (🔒, 🛡, 🟢, 🚨, etc.)
    }

    private fun commonPrefixLength(a: String, b: String): Int {
        var i = 0
        val max = minOf(a.length, b.length)
        while (i < max && a[i] == b[i]) i++
        return i
    }

    private fun commonSuffixLength(a: String, b: String): Int {
        var i = 0
        val max = minOf(a.length, b.length)
        while (i < max && a[a.length - 1 - i] == b[b.length - 1 - i]) i++
        return i
    }
}
