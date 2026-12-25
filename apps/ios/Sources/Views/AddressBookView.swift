import SwiftUI

/// Local Address Book including explicit External Vault / Ledger Stax entry
/// for self-transfer badging and local-only anti-address-poisoning protection.
public struct AddressBookView: View {
    public let container: AppContainer

    @State private var labelInput: String = ""
    @State private var addressInput: String = ""
    @State private var isExternalVault: Bool = false
    @State private var errorMessage: String?

    public var body: some View {
        NavigationStack {
            List {
                Section("Add Trusted Recipient / External Vault") {
                    TextField("Label (e.g., Ledger Stax Vault, Exchange)", text: $labelInput)
                    TextField("0x… EVM Address", text: $addressInput)
                        .font(.system(.callout, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Toggle("Mark as Own External Vault (Ledger Stax)", isOn: $isExternalVault)

                    if let err = errorMessage {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }

                    Button("Save to Local Address Book") {
                        addEntry()
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section("Trusted Addresses (\(container.policyStore.state.addressBook.count))") {
                    if container.policyStore.state.addressBook.isEmpty {
                        Text("No saved addresses yet. Add your external hardware vault so self-transfers are badged and poisoning lookalikes are caught locally.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(container.policyStore.state.addressBook) { entry in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(entry.label)
                                        .font(.headline)
                                    Spacer()
                                    if entry.isExternalVault {
                                        Text("EXTERNAL VAULT")
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.indigo.opacity(0.18), in: Capsule())
                                            .foregroundStyle(.indigo)
                                    }
                                }
                                Text(entry.address)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            .swipeActions {
                                Button("Delete", role: .destructive) {
                                    container.policyStore.removeAddressBookEntry(id: entry.id)
                                }
                            }
                        }
                    }
                }

                Section("Anti-Poisoning Guarantee") {
                    Text("Anti-address-poisoning compares new recipients ONLY against this local Address Book, your External Vault, and your own signed outbound transfer history — NEVER against incoming dust transactions.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Address Book")
        }
    }

    private func addEntry() {
        errorMessage = nil
        let cleanLabel = labelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanLabel.isEmpty else {
            errorMessage = "Enter a label."
            return
        }
        guard AddressFormatting.isValidEvmAddress(addressInput),
              AddressFormatting.hasValidChecksum(addressInput) else {
            errorMessage = "Enter a valid EVM address with valid EIP-55 checksum."
            return
        }
        do {
            try container.policyStore.addAddressBookEntry(
                AddressBookEntry(label: cleanLabel, address: addressInput, isExternalVault: isExternalVault)
            )
            container.authLog.append(
                eventType: "ADDRESS_BOOK_ADDED",
                summary: "Saved '\(cleanLabel)' (\(addressInput)) externalVault=\(isExternalVault)"
            )
            labelInput = ""
            addressInput = ""
            isExternalVault = false
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
