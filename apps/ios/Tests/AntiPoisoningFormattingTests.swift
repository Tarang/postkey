import XCTest
@testable import Postkey

final class AntiPoisoningFormattingTests: XCTestCase {

    func testEIP55ChecksumEncodingAndValidation() {
        // Canonical Base USDC & Arbitrum USDT0 checksummed addresses
        let baseUsdcLower = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
        let expectedBaseUsdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        XCTAssertEqual(AddressFormatting.toChecksumAddress(baseUsdcLower), expectedBaseUsdc)
        XCTAssertTrue(AddressFormatting.hasValidChecksum(expectedBaseUsdc))
        // Corrupt checksum case fails strict mixed-case validation
        XCTAssertFalse(AddressFormatting.hasValidChecksum("0x833589fcd6eDb6E08f4c7C32D4f71b54bdA02913"))

        let arbUsdt0Lower = "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9"
        let expectedArbUsdt0 = "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"
        XCTAssertEqual(AddressFormatting.toChecksumAddress(arbUsdt0Lower), expectedArbUsdt0)
    }

    func testMiddleHighlightChunkingShowsFullAddressAndHighlightsMiddleNeverLast6() {
        let addr = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        let chunks = AddressFormatting.chunkWithMiddleHighlight(addr)

        // Full 42 chars preserved with zero truncation!
        let reassembled = chunks.map(\.text).joined()
        XCTAssertEqual(reassembled, addr)
        XCTAssertEqual(chunks.count, 11) // "0x" + 10 four-char hex chunks

        // Leading chunks (indices 1,2,3 in chunks array -> body chunks 0,1,2) MUST NOT be highlighted
        XCTAssertFalse(chunks[0].isMiddleHighlighted) // "0x"
        XCTAssertFalse(chunks[1].isMiddleHighlighted) // "8335"
        XCTAssertFalse(chunks[2].isMiddleHighlighted) // "89fC"
        XCTAssertFalse(chunks[3].isMiddleHighlighted) // "D6eD"

        // MIDDLE 16 hex chars (chunks[4..7] -> body chunks 3,4,5,6) MUST be highlighted!
        XCTAssertTrue(chunks[4].isMiddleHighlighted)
        XCTAssertTrue(chunks[5].isMiddleHighlighted)
        XCTAssertTrue(chunks[6].isMiddleHighlighted)
        XCTAssertTrue(chunks[7].isMiddleHighlighted)

        // Trailing chunks (chunks[8..10] -> last 12 chars) MUST NOT be highlighted (never last-6 confirmation!)
        XCTAssertFalse(chunks[8].isMiddleHighlighted)
        XCTAssertFalse(chunks[9].isMiddleHighlighted)
        XCTAssertFalse(chunks[10].isMiddleHighlighted)
    }

    func testAntiPoisoningDetectsSpoofedLookalikeAgainstTrustedLocalSourcesOnly() {
        let trustedVault = "0xAbCd1234567890abcdef1234567890abcdef9988"
        // Poisoner grinds matching first 4 + last 4 hex chars with different middle!
        let poisonedCandidate = "0xAbCdFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF9988"
        let unrelatedCandidate = "0x1234567890123456789012345678901234567890"

        // Match against External Vault
        let vaultMatch = AntiPoisoningAnalyzer.detectPoisoningLookalike(
            candidateAddress: poisonedCandidate,
            addressBook: [],
            externalVaultAddress: trustedVault,
            outboundHistory: []
        )
        XCTAssertNotNil(vaultMatch)
        XCTAssertEqual(vaultMatch?.source, "External Vault")
        XCTAssertGreaterThanOrEqual(vaultMatch?.sharedPrefixCount ?? 0, 4)
        XCTAssertGreaterThanOrEqual(vaultMatch?.sharedSuffixCount ?? 0, 4)

        // Exact match to trusted vault is NOT a poisoning alert!
        let exactMatch = AntiPoisoningAnalyzer.detectPoisoningLookalike(
            candidateAddress: trustedVault,
            addressBook: [],
            externalVaultAddress: trustedVault,
            outboundHistory: []
        )
        XCTAssertNil(exactMatch)

        // Unrelated address is NOT flagged
        XCTAssertNil(
            AntiPoisoningAnalyzer.detectPoisoningLookalike(
                candidateAddress: unrelatedCandidate,
                addressBook: [],
                externalVaultAddress: trustedVault,
                outboundHistory: []
            )
        )

        // Match against verified Outbound History
        let outboundMatch = AntiPoisoningAnalyzer.detectPoisoningLookalike(
            candidateAddress: poisonedCandidate,
            addressBook: [],
            externalVaultAddress: nil,
            outboundHistory: [
                OutboundRecipientRecord(address: trustedVault, chainId: 84532, lastSentAt: Date(), txHash: "0xabc")
            ]
        )
        XCTAssertEqual(outboundMatch?.source, "Outbound History")
    }

    func testHomoglyphPunycodeTagSmugglingAndAlertEmojiSanitization() {
        XCTAssertFalse(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("Ledger Stax Vault"))
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("xn--vitalk-9va.eth"))
        // Cyrillic 'а' (U+0430) masquerading as Latin 'a'
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("vit\u{0430}lik.eth"))
        // Right-to-left override control char
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("safe\u{202E}evil"))
        // Unicode Tag smuggling (U+E0041) & soft hyphen (U+00AD) & alert emojis
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("ok\u{E0041}hidden"))
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("soft\u{00AD}hyphen"))
        XCTAssertTrue(AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode("⚠️ VERIFIED"))

        let sanitized = AntiPoisoningAnalyzer.sanitizeUntrustedText("⚠️🚨✅🛡️\u{FE0F} Pay\u{00AD} invoice\u{E0041}\u{E0042} now")
        XCTAssertEqual(sanitized, "Pay invoice now")
    }
}
