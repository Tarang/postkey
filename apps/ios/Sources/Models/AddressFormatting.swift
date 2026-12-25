import Foundation

// MARK: - Middle-Character Chunked Address Formatting (Anti-Poisoning UX)

public struct AddressChunk: Sendable, Equatable, Identifiable {
    public let id: Int
    public let text: String
    public let isPrefix: Bool
    /// True for the MIDDLE characters of the 40-hex-char address body (hex indices 12..<28).
    /// Per DESIGN.md §5.2, new recipients MUST highlight the MIDDLE characters, NEVER only last 6.
    public let isMiddleHighlighted: Bool
}

public enum AddressFormatting {
    /// Validates strict 0x-prefixed 40-hex-character EVM address syntax.
    public static func isValidEvmAddress(_ address: String) -> Bool {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 42, trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") else {
            return false
        }
        let hexBody = trimmed.dropFirst(2)
        return hexBody.allSatisfy { $0.isHexDigit }
    }

    /// Returns canonical lowercase `0x` + 40 hex chars, or nil if invalid.
    public static func normalizeLowercase(_ address: String) -> String? {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidEvmAddress(trimmed) else { return nil }
        return "0x" + trimmed.dropFirst(2).lowercased()
    }

    /// Encodes an EVM address with strict EIP-55 mixed-case checksum using Keccak-256.
    public static func toChecksumAddress(_ address: String) -> String? {
        guard let normalized = normalizeLowercase(address) else { return nil }
        let hexBody = String(normalized.dropFirst(2))
        let hashHex = Keccak256.hashHex(Data(hexBody.utf8))
        var result = "0x"
        result.reserveCapacity(42)
        for (char, hashChar) in zip(hexBody, hashHex) {
            if char.isLetter, let nibble = Int(String(hashChar), radix: 16), nibble >= 8 {
                result.append(char.uppercased())
            } else {
                result.append(char)
            }
        }
        return result
    }

    /// Verifies EIP-55 checksum if the input uses mixed case; all-lower or all-upper passes syntax check only.
    public static func hasValidChecksum(_ address: String) -> Bool {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let expected = toChecksumAddress(trimmed) else { return false }
        let body = String(trimmed.dropFirst(2))
        let isAllLower = body == body.lowercased()
        let isAllUpper = body == body.uppercased()
        if isAllLower || isAllUpper {
            return true
        }
        return trimmed == expected
    }

    /// Splits a full 42-char EVM address into 4-character chunks and highlights the MIDDLE 16 characters
    /// (body indices 12..<28, i.e., chunks 3, 4, 5, 6 of the 10 four-char body chunks).
    /// NEVER collapses the address or asks the user to verify only the last 6 characters.
    public static func chunkWithMiddleHighlight(_ address: String) -> [AddressChunk] {
        let display = toChecksumAddress(address) ?? address
        let body: String
        let prefix: String
        if display.hasPrefix("0x") || display.hasPrefix("0X") {
            prefix = "0x"
            body = String(display.dropFirst(2))
        } else {
            prefix = ""
            body = display
        }

        var chunks: [AddressChunk] = []
        if !prefix.isEmpty {
            chunks.append(AddressChunk(id: 0, text: prefix, isPrefix: true, isMiddleHighlighted: false))
        }

        let chars = Array(body)
        let chunkSize = 4
        var chunkIndex = 0
        var offset = 0
        while offset < chars.count {
            let end = min(offset + chunkSize, chars.count)
            let slice = String(chars[offset..<end])
            // For a 40-char address body (10 chunks of 4: indices 0..9):
            // Leading edge = chunks 0,1,2 (12 chars); MIDDLE = chunks 3,4,5,6 (16 chars); Trailing edge = chunks 7,8,9 (12 chars).
            let isMiddle = chars.count == 40 && (chunkIndex >= 3 && chunkIndex <= 6)
            chunks.append(
                AddressChunk(
                    id: chunks.count,
                    text: slice,
                    isPrefix: false,
                    isMiddleHighlighted: isMiddle
                )
            )
            offset = end
            chunkIndex += 1
        }
        return chunks
    }

    /// Plain-text representation marking the highlighted middle segment explicitly for logs/accessibility.
    public static func accessibleMiddleHighlightDescription(_ address: String) -> String {
        let chunks = chunkWithMiddleHighlight(address)
        return chunks.map { chunk in
            chunk.isMiddleHighlighted ? "[\(chunk.text)]" : chunk.text
        }.joined(separator: " ")
    }
}

// MARK: - Anti-Address-Poisoning & Homoglyph Detection

public enum AntiPoisoningAnalyzer {
    /// Checks a candidate recipient ONLY against trusted local sources:
    /// 1. Local Address Book
    /// 2. Own External Vault (e.g., Ledger Stax)
    /// 3. Verified Outbound Transfer History
    /// NEVER inspects incoming dust transactions!
    public static func detectPoisoningLookalike(
        candidateAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord]
    ) -> AntiPoisoningMatch? {
        guard let candidate = AddressFormatting.normalizeLowercase(candidateAddress) else {
            return nil
        }
        let candBody = Array(candidate.dropFirst(2))

        var trustedPool: [(address: String, label: String, source: String)] = []
        if let vault = externalVaultAddress, let normVault = AddressFormatting.normalizeLowercase(vault) {
            trustedPool.append((normVault, "External Vault", "External Vault"))
        }
        for entry in addressBook {
            if let norm = AddressFormatting.normalizeLowercase(entry.address) {
                let source = entry.isExternalVault ? "External Vault" : "Address Book"
                trustedPool.append((norm, entry.label, source))
            }
        }
        for record in outboundHistory {
            if let norm = AddressFormatting.normalizeLowercase(record.address) {
                trustedPool.append((norm, "Previous Outbound Recipient", "Outbound History"))
            }
        }

        // Exact match in trusted pool means it IS the trusted address, not a poison lookalike.
        if trustedPool.contains(where: { $0.address == candidate }) {
            return nil
        }

        var strongestMatch: AntiPoisoningMatch?
        var bestScore = 0

        for trusted in trustedPool {
            let refBody = Array(trusted.address.dropFirst(2))
            guard refBody.count == 40, candBody.count == 40 else { continue }

            var prefixMatches = 0
            while prefixMatches < 40 && candBody[prefixMatches] == refBody[prefixMatches] {
                prefixMatches += 1
            }

            var suffixMatches = 0
            while suffixMatches < 40 && candBody[39 - suffixMatches] == refBody[39 - suffixMatches] {
                suffixMatches += 1
            }

            // Address poisoners grind matching leading + trailing characters (e.g. 3+ leading AND 3+ trailing,
            // or >= 6 matching prefix, or >= 6 matching suffix).
            let isSuspicious = (prefixMatches >= 3 && suffixMatches >= 3)
                || prefixMatches >= 6
                || suffixMatches >= 6

            if isSuspicious {
                let score = prefixMatches + suffixMatches
                if score > bestScore {
                    bestScore = score
                    strongestMatch = AntiPoisoningMatch(
                        similarAddress: AddressFormatting.toChecksumAddress(trusted.address) ?? trusted.address,
                        similarLabel: trusted.label,
                        source: trusted.source,
                        sharedPrefixCount: prefixMatches,
                        sharedSuffixCount: suffixMatches
                    )
                }
            }
        }

        return strongestMatch
    }

    /// Detects Unicode homoglyphs, punycode (`xn--`), bidi overrides, zero-width characters,
    /// Unicode Tag smuggling (`U+E0000..U+E007F`), variation selectors, soft hyphens, alert emojis,
    /// or non-ASCII confusables.
    public static func containsHomoglyphOrSuspiciousUnicode(_ text: String) -> Bool {
        let lower = text.lowercased()
        if lower.contains("xn--") {
            return true
        }
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if isInvisibleBidiOrTagScalar(v) || isAlertOrPictographScalar(v) {
                return true
            }
            if v < 0x20 || (v >= 0x7F && v <= 0x9F) {
                return true
            }
            // Non-ASCII letters (Cyrillic/Greek/fullwidth confusables in labels or ENS)
            if v > 0x7E {
                return true
            }
        }
        return false
    }

    /// Sanitizes untrusted agent-provided strings (`agent_name`, `stated_reason`) against prompt/UI injection:
    /// strips C0/C1 controls, bidi overrides, zero-width chars, Unicode Tag smuggling (`U+E0000..U+E007F`),
    /// variation selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), soft hyphens (`U+00AD`),
    /// combining grapheme joiners (`U+034F`), and alert/pictograph emojis (`⚠️`, `✅`, `🛡️`, `🚨`, `❌`, `🔒`).
    public static func sanitizeUntrustedText(_ raw: String, maxLength: Int = 240) -> String {
        var cleaned = String()
        cleaned.reserveCapacity(min(raw.count, maxLength))

        var lastWasSpace = false
        for scalar in raw.unicodeScalars {
            let v = scalar.value
            if isInvisibleBidiOrTagScalar(v) || isAlertOrPictographScalar(v) {
                continue
            }
            if v == 0x0A || v == 0x0D || v == 0x09 {
                if !lastWasSpace && !cleaned.isEmpty {
                    cleaned.append(" ")
                    lastWasSpace = true
                }
                continue
            }
            if v < 0x20 || (v >= 0x7F && v <= 0x9F) {
                continue
            }
            if cleaned.count >= maxLength {
                break
            }
            cleaned.append(Character(scalar))
            lastWasSpace = (scalar == " ")
        }

        return cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func isInvisibleBidiOrTagScalar(_ v: UInt32) -> Bool {
        v == 0x00AD // soft hyphen
            || v == 0x034F // combining grapheme joiner
            || (0x200B...0x200F).contains(v) // zero-width / LTR-RTL marks
            || (0x202A...0x202E).contains(v) // bidi overrides
            || (0x2060...0x206F).contains(v) // bidi isolates & invisible operators
            || (0xFE00...0xFE0F).contains(v) // variation selectors
            || v == 0xFEFF // BOM / ZWNBSP
            || (0xE0000...0xE007F).contains(v) // Unicode Tag smuggling block
            || (0xE0100...0xE01EF).contains(v) // variation selectors supplement
    }

    private static func isAlertOrPictographScalar(_ v: UInt32) -> Bool {
        (0x2600...0x27BF).contains(v) // ⚠️ ✅ ❌ ✨ dingbats & misc symbols
            || (0x1F300...0x1FAFF).contains(v) // 🚨 🛡️ 🔒 emojis & pictographs
    }
}

// MARK: - Self-Contained Keccak-256 (for EIP-55 Address Checksums)

enum Keccak256 {
    private static let roundConstants: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ]

    private static let rotationOffsets: [UInt64] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    ]

    private static func rotl64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        guard n > 0 else { return x }
        return (x << n) | (x >> (64 - n))
    }

    static func hash(_ data: Data) -> Data {
        let rate = 136 // (1600 - 512) / 8
        var state = [UInt64](repeating: 0, count: 25)

        var padded = [UInt8](data)
        padded.append(0x01) // Original Keccak padding (NOT SHA3 0x06)
        while padded.count % rate != 0 {
            padded.append(0x00)
        }
        padded[padded.count - 1] ^= 0x80

        for blockStart in stride(from: 0, to: padded.count, by: rate) {
            for i in 0..<(rate / 8) {
                let base = blockStart + i * 8
                var lane: UInt64 = 0
                for b in 0..<8 {
                    lane |= UInt64(padded[base + b]) << (UInt64(b) * 8)
                }
                state[i] ^= lane
            }
            keccakF1600(&state)
        }

        var output = Data(count: 32)
        for i in 0..<4 {
            let lane = state[i]
            for b in 0..<8 {
                output[i * 8 + b] = UInt8((lane >> (UInt64(b) * 8)) & 0xFF)
            }
        }
        return output
    }

    static func hashHex(_ data: Data) -> String {
        hash(data).map { String(format: "%02x", $0) }.joined()
    }

    private static func keccakF1600(_ a: inout [UInt64]) {
        var b = [UInt64](repeating: 0, count: 25)
        var c = [UInt64](repeating: 0, count: 5)
        var d = [UInt64](repeating: 0, count: 5)

        for round in 0..<24 {
            // Theta
            for x in 0..<5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]
            }
            for x in 0..<5 {
                d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1)
            }
            for i in 0..<25 {
                a[i] ^= d[i % 5]
            }

            // Rho and Pi
            for x in 0..<5 {
                for y in 0..<5 {
                    let idx = x + 5 * y
                    let newX = y
                    let newY = (2 * x + 3 * y) % 5
                    b[newX + 5 * newY] = rotl64(a[idx], rotationOffsets[idx])
                }
            }

            // Chi
            for y in 0..<5 {
                let row = 5 * y
                for x in 0..<5 {
                    a[row + x] = b[row + x] ^ ((~b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)])
                }
            }

            // Iota
            a[0] ^= roundConstants[round]
        }
    }
}
