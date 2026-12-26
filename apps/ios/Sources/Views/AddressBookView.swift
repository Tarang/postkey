import SwiftUI

/// Local Trusted Contacts & External Vault (Ledger) list (pushed inside parent `NavigationStack` — NO nested `NavigationStack`!).
/// Used for self-transfer badging and strictly local anti-address-poisoning protection.
public struct AddressBookView: View {
    public let container: AppContainer

    @State private var labelInput: String = ""
    @State private var addressInput: String = ""
    @State private var isExternalVault: Bool = false
    @State private var errorMessage: String?

    public var body: some View {
        AdaptivePageContainer(spacing: 18) {
            PostkeyCard {
                Text("Add Trusted Address")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)

                PostkeyInputBox("Name") {
                    TextField("e.g., My Ledger, Coinbase, Alice", text: $labelInput)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                PostkeyInputBox("Ethereum Address") {
                    TextField("0x…", text: $addressInput)
                        .font(.system(.callout, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }

                Toggle(isOn: $isExternalVault) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("This is my own main vault (e.g., Ledger)")
                            .font(.subheadline)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                        Text("Badges transfers here as self-transfers.")
                            .font(.caption2)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                }
                .tint(PostkeyTheme.accent)

                if let err = errorMessage {
                    PostkeyBanner(.error, title: err)
                }

                PostkeyPrimaryButton("Save Contact", icon: "plus.circle.fill") {
                    addEntry()
                }
            }

            VStack(alignment: .leading, spacing: 10) {
                Text("Saved Contacts (\(container.policyStore.state.addressBook.count))")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)

                if container.policyStore.state.addressBook.isEmpty {
                    PostkeyCard {
                        Text("No saved contacts yet. Adding your main hardware wallet helps Postkey warn you if a spoofed lookalike address ever appears.")
                            .font(.subheadline)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                } else {
                    ForEach(container.policyStore.state.addressBook) { entry in
                        PostkeyCard {
                            HStack {
                                Text(entry.label)
                                    .font(.headline)
                                    .foregroundStyle(PostkeyTheme.textPrimary)
                                Spacer()
                                if entry.isExternalVault {
                                    PostkeyStatusBadge("My Vault", color: PostkeyTheme.cyan)
                                }
                                Button {
                                    container.policyStore.removeAddressBookEntry(id: entry.id)
                                } label: {
                                    Image(systemName: "trash")
                                        .font(.caption)
                                        .foregroundStyle(PostkeyTheme.coral)
                                }
                                .buttonStyle(.plain)
                            }
                            Text(entry.address)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(PostkeyTheme.textSecondary)
                                .textSelection(.enabled)
                        }
                    }
                }
            }

            PostkeyBanner(
                .info,
                title: "Spoof Protection",
                message: "Postkey compares new recipients strictly against this local list and your own past sends — never incoming spam transfers."
            )
        }
        .navigationTitle("Contacts")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
    }

    private func addEntry() {
        errorMessage = nil
        let cleanLabel = labelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanLabel.isEmpty else {
            errorMessage = "Enter a contact name."
            return
        }
        guard AddressFormatting.isValidEvmAddress(addressInput),
              AddressFormatting.hasValidChecksum(addressInput) else {
            errorMessage = "Enter a valid 0x Ethereum address."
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
