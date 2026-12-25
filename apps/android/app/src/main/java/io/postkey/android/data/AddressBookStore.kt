package io.postkey.android.data

import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.security.VaultBlobStorage
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.UUID

@Serializable
data class AddressBookEntry(
    val id: String,
    val label: String,
    val address: String,
    val isExternalVault: Boolean = false,
    val note: String = "",
    val addedAtEpochSec: Long
)

@Serializable
data class OutboundRecipientRecord(
    val address: String,
    val lastTxHash: String,
    val lastSentAtEpochSec: Long,
    val chainId: Long = 8453L
)

@Serializable
data class AddressBookSnapshot(
    val contacts: List<AddressBookEntry> = emptyList(),
    val outboundHistory: List<OutboundRecipientRecord> = emptyList()
)

/**
 * Local Address Book + External Vault (Ledger Stax) + Outbound-Only History (DESIGN.md §5.2).
 *
 * Security invariant: Anti-address-poisoning comparisons strictly use ONLY this store's
 * trusted contacts, configured External Vault address, and verified OUTBOUND recipients —
 * NEVER incoming dust spam!
 */
class AddressBookStore(
    private val storage: VaultBlobStorage,
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        private const val STORAGE_KEY = "local_address_book_v1"
    }

    @Volatile
    private var snapshot: AddressBookSnapshot = load()

    val contacts: List<AddressBookEntry>
        get() = snapshot.contacts

    val outboundHistory: List<OutboundRecipientRecord>
        get() = snapshot.outboundHistory

    val externalVault: AddressBookEntry?
        get() = snapshot.contacts.firstOrNull { it.isExternalVault }

    @Synchronized
    fun addOrUpdateContact(
        label: String,
        address: String,
        isExternalVault: Boolean = false,
        note: String = "",
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): AddressBookEntry {
        val cleanAddr = address.trim()
        require(AntiPoisoningFormatter.isValidEvmAddress(cleanAddr)) {
            "Invalid EVM address: $address"
        }
        val cleanLabel = AntiPoisoningFormatter.sanitizeUntrustedText(label, maxLength = 48)
        require(cleanLabel.isNotBlank()) { "Contact label cannot be blank" }

        val cleanedList = snapshot.contacts.filterNot { existing ->
            existing.address.equals(cleanAddr, ignoreCase = true) ||
                (isExternalVault && existing.isExternalVault)
        }
        val entry = AddressBookEntry(
            id = "addr_" + UUID.randomUUID().toString().take(12),
            label = cleanLabel,
            address = cleanAddr,
            isExternalVault = isExternalVault,
            note = AntiPoisoningFormatter.sanitizeUntrustedText(note, maxLength = 120),
            addedAtEpochSec = nowEpochSec
        )
        snapshot = snapshot.copy(contacts = cleanedList + entry)
        persist()
        return entry
    }

    @Synchronized
    fun removeContact(id: String) {
        snapshot = snapshot.copy(contacts = snapshot.contacts.filterNot { it.id == id })
        persist()
    }

    /**
     * Records a recipient ONLY after the user signed and broadcast an OUTBOUND transfer.
     * Incoming transfers / dust spam MUST NEVER be added here.
     */
    @Synchronized
    fun recordVerifiedOutboundRecipient(
        address: String,
        txHash: String,
        chainId: Long = 8453L,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ) {
        val clean = address.trim()
        if (!AntiPoisoningFormatter.isValidEvmAddress(clean)) return
        val filtered = snapshot.outboundHistory.filterNot {
            it.address.equals(clean, ignoreCase = true) && it.chainId == chainId
        }
        snapshot = snapshot.copy(
            outboundHistory = filtered + OutboundRecipientRecord(
                address = clean,
                lastTxHash = txHash,
                lastSentAtEpochSec = nowEpochSec,
                chainId = chainId
            )
        )
        persist()
    }

    fun lookupLabel(address: String): AddressBookEntry? =
        snapshot.contacts.firstOrNull { it.address.equals(address.trim(), ignoreCase = true) }

    fun isKnownOutboundOrBook(address: String): Boolean {
        val clean = address.trim()
        return snapshot.contacts.any { it.address.equals(clean, ignoreCase = true) } ||
            snapshot.outboundHistory.any { it.address.equals(clean, ignoreCase = true) }
    }

    /**
     * Returns ONLY trusted references for anti-address-poisoning inspection.
     */
    fun trustedAntiPoisoningReferences(): List<AntiPoisoningFormatter.TrustedAddressReference> {
        val refs = mutableListOf<AntiPoisoningFormatter.TrustedAddressReference>()
        for (c in snapshot.contacts) {
            refs += AntiPoisoningFormatter.TrustedAddressReference(
                label = if (c.isExternalVault) "${c.label} (External Vault)" else c.label,
                address = c.address,
                source = if (c.isExternalVault) {
                    AntiPoisoningFormatter.ReferenceSource.EXTERNAL_VAULT
                } else {
                    AntiPoisoningFormatter.ReferenceSource.ADDRESS_BOOK
                }
            )
        }
        for (out in snapshot.outboundHistory) {
            if (refs.none { it.address.equals(out.address, ignoreCase = true) }) {
                refs += AntiPoisoningFormatter.TrustedAddressReference(
                    label = "Previous Outbound Recipient",
                    address = out.address,
                    source = AntiPoisoningFormatter.ReferenceSource.OUTBOUND_HISTORY
                )
            }
        }
        return refs
    }

    private fun persist() {
        storage.writeString(STORAGE_KEY, json.encodeToString(AddressBookSnapshot.serializer(), snapshot))
    }

    private fun load(): AddressBookSnapshot {
        val raw = storage.readString(STORAGE_KEY) ?: return AddressBookSnapshot()
        return runCatching {
            json.decodeFromString(AddressBookSnapshot.serializer(), raw)
        }.getOrElse { AddressBookSnapshot() }
    }
}
