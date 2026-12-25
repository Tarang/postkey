package io.postkey.android.bridge

import io.postkey.android.data.AddressBookStore
import io.postkey.android.security.InMemoryVaultBlobStorage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AntiPoisoningFormatterTest {

    @Test
    fun `middle-character formatter preserves full 42-char address and highlights middle 24 hex chars`() {
        val addr = "0x1234567890abcdef1234567890abcdef12345678"
        val formatted = AntiPoisoningFormatter.formatMiddleHighlightAddress(addr)

        assertEquals(addr, formatted.fullAddress)
        assertEquals(10, formatted.allChunks.size)
        assertEquals("0x1234 5678", formatted.prefixSegment)
        // Middle 6 chunks = 24 hex characters highlighted (NEVER last-6 confirmation!)
        assertEquals(listOf("90ab", "cdef", "1234", "5678", "90ab", "cdef"), formatted.middleHighlightedChunks)
        assertEquals("1234 5678", formatted.suffixSegment)
        assertEquals("0x 1234 5678 90ab cdef 1234 5678 90ab cdef 1234 5678", formatted.formattedFull())
    }

    @Test
    fun `detects prefix-suffix address poisoning against External Vault, Address Book, and Outbound History only`() {
        val storage = InMemoryVaultBlobStorage()
        val book = AddressBookStore(storage)

        val vaultAddr = "0xAbCd11112222333344445555666677778888Ef99"
        book.addOrUpdateContact("Ledger Stax", vaultAddr, isExternalVault = true)

        val outboundAddr = "0xDeadBeef0000111122223333444455556666Cafe"
        book.recordVerifiedOutboundRecipient(outboundAddr, "0x" + "aa".repeat(32))

        val refs = book.trustedAntiPoisoningReferences()

        // 1. Classic lookalike mimicking External Vault (matching 4 leading + 4 trailing, different middle)
        val poisonedVaultLookalike = "0xAbCd99998888777766665555444433332222Ef99"
        val report1 = AntiPoisoningFormatter.checkAddressPoisoning(poisonedVaultLookalike, null, refs)
        assertTrue(report1.isSuspicious)
        assertTrue(report1.matchedReferenceLabel!!.contains("Ledger Stax"))

        // 2. Lookalike mimicking verified outbound history recipient
        val poisonedOutboundLookalike = "0xDeadBeef9999888877776666555544443333Cafe"
        val report2 = AntiPoisoningFormatter.checkAddressPoisoning(poisonedOutboundLookalike, null, refs)
        assertTrue(report2.isSuspicious)

        // 3. Exact match with External Vault is NOT suspicious
        val exactReport = AntiPoisoningFormatter.checkAddressPoisoning(vaultAddr, null, refs)
        assertFalse(exactReport.isSuspicious)

        // 4. Unrelated legitimate new address is NOT flagged as poisoning
        val unrelated = "0x7777666655554444333322221111000099998888"
        val report3 = AntiPoisoningFormatter.checkAddressPoisoning(unrelated, null, refs)
        assertFalse(report3.isSuspicious)
    }

    @Test
    fun `detects Unicode Cyrillic homoglyph and punycode ENS spoofing`() {
        val candidate = "0x7777666655554444333322221111000099998888"
        // Cyrillic 'а' (\u0430) disguised in "vitalik.eth"
        val cyrillicEns = "vit\u0430lik.eth"
        val report1 = AntiPoisoningFormatter.checkAddressPoisoning(candidate, cyrillicEns, emptyList())
        assertTrue(report1.isSuspicious)
        assertTrue(report1.homoglyphDetected)

        // Punycode xn--
        val report2 = AntiPoisoningFormatter.checkAddressPoisoning(candidate, "xn--vitalik-9za.eth", emptyList())
        assertTrue(report2.isSuspicious)
        assertTrue(report2.homoglyphDetected)

        // Clean ASCII ENS passes
        val clean = AntiPoisoningFormatter.checkAddressPoisoning(candidate, "alice.eth", emptyList())
        assertFalse(clean.isSuspicious)
        assertFalse(clean.homoglyphDetected)
    }

    @Test
    fun `sanitizes untrusted agent text stripping BiDi overrides, ANSI escapes, Unicode Tag smuggling, and alert emojis`() {
        val tagSmuggle = StringBuilder().appendCodePoint(0xE0041).appendCodePoint(0xE0042).toString()
        val hostile = "\u001B[31mURGENT\u001B[0m \u202Espoof\u202C\u00AD\u034F$tagSmuggle✅🔒🛡⚠🟢🚨\nFAKE ALERT"
        val clean = AntiPoisoningFormatter.sanitizeUntrustedText(hostile, maxLength = 64)
        assertFalse(clean.contains('\u001B'))
        assertFalse(clean.contains('\u202E'))
        assertFalse(clean.contains('\u00AD'))
        assertFalse(clean.contains('\u034F'))
        assertFalse(clean.contains('\n'))
        assertFalse(clean.contains("✅"))
        assertFalse(clean.contains("🔒"))
        assertFalse(clean.contains("⚠"))
        assertFalse(clean.contains("🚨"))
        assertFalse(clean.codePoints().anyMatch { it in 0xE0000..0xE007F })
        assertTrue(AntiPoisoningFormatter.hasSuspiciousHomoglyph("app$tagSmuggle.eth"))
        assertTrue(clean.length <= 64)
    }
}
