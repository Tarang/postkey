import SwiftUI

public struct AddressBookView: View {
    public let container: AppContainer
    @State private var adding = false
    @State private var query = ""
    @State private var savedName: String?
    @State private var contactToRemove: AddressBookEntry?

    private var contacts: [AddressBookEntry] { container.policyStore.state.addressBook }
    private var results: [AddressBookEntry] {
        let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return contacts.filter {
            text.isEmpty || $0.label.localizedCaseInsensitiveContains(text) || $0.address.localizedCaseInsensitiveContains(text)
        }.sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
    }

    public var body: some View {
        AdaptiveColumns {
            PostkeyCard {
                PostkeyIcon("person.2.fill")
                Text("Your contacts").font(.title.bold()).accessibilityAddTraits(.isHeader)
                Text("Save an address you’ve checked. Postkey compares new recipients with saved contacts and past payments you sent.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                PostkeyPrimaryButton("Add contact", icon: "plus") { adding = true }
            }
            if let savedName {
                PostkeyBanner(.success, title: "\(savedName) saved")
            }
            if contacts.count > 4 {
                PostkeyInputBox("Find a contact") {
                    TextField("Name or address", text: $query)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
            }
        } detail: {
            if contacts.isEmpty {
                ContentUnavailableView("No contacts yet", systemImage: "person.crop.circle",
                    description: Text("Incoming payments never add contacts."))
            } else if results.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                Text("Saved on this iPhone").font(.headline).accessibilityAddTraits(.isHeader)
                ForEach(results) { contact($0) }
            }
        }
        .navigationTitle("Contacts")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: contacts.count) { _, count in
            if count <= 4 { query = "" }
        }
        .sheet(isPresented: $adding) {
            ContactEditor(container: container) { label in
                query = ""
                savedName = label
                adding = false
            }
        }
        .alert("Remove this contact?", isPresented: Binding(
            get: { contactToRemove != nil },
            set: { if !$0 { contactToRemove = nil } }
        ), presenting: contactToRemove) { entry in
            Button("Remove", role: .destructive) {
                container.policyStore.removeAddressBookEntry(id: entry.id)
                savedName = nil
            }
            Button("Cancel", role: .cancel) {}
        } message: { entry in
            Text("Postkey will remove \(entry.label) from contacts on this iPhone.")
        }
    }

    private func contact(_ entry: AddressBookEntry) -> some View {
        PostkeyCard(padding: 16) {
            HStack(spacing: 12) {
                Text(verbatim: String(entry.label.prefix(1)).uppercased())
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.accent)
                    .frame(width: 42, height: 42)
                    .background(PostkeyTheme.accent.opacity(0.1), in: Circle())
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: entry.label).font(.headline)
                    if entry.isExternalVault {
                        Text("My own wallet").font(.footnote).foregroundStyle(PostkeyTheme.accent)
                    }
                }
                Spacer(minLength: 0)
                Button(role: .destructive) { contactToRemove = entry } label: {
                    Image(systemName: "trash")
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel("Remove \(entry.label)")
            }
            Text(verbatim: entry.address)
                .font(.system(.subheadline, design: .monospaced))
                .textSelection(.enabled)
                .foregroundStyle(PostkeyTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .environment(\.layoutDirection, .leftToRight)
                .accessibilityLabel(Text(verbatim: entry.address).speechSpellsOutCharacters())
        }
    }
}

private struct ContactEditor: View {
    let container: AppContainer
    let onSave: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var labelInput = ""
    @State private var addressInput = ""
    @State private var isExternalVault = false
    @State private var errorMessage: String?
    @FocusState private var focusedField: Field?
    private enum Field { case name, address }

    private var address: String { addressInput.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        NavigationStack {
            AdaptiveColumns {
                PostkeyCard {
                    PostkeyInputBox("Name") {
                        TextField("Name or nickname", text: $labelInput)
                            .focused($focusedField, equals: .name)
                            .submitLabel(.next)
                            .onSubmit { focusedField = .address }
                    }
                    PostkeyInputBox("Wallet address") {
                        TextField("0x…", text: $addressInput, axis: .vertical)
                            .font(.system(.callout, design: .monospaced))
                            .lineLimit(2...6)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .focused($focusedField, equals: .address)
                    }
                    Toggle(isOn: $isExternalVault) {
                        Text("My own wallet").font(.body.weight(.medium))
                        Text("Mark this as another wallet you own.").font(.footnote)
                    }.tint(PostkeyTheme.accent)
                }
            } detail: {
                PostkeyCard {
                    Text("Check the address").font(.headline)
                    Text("Compare every group with the address the recipient gave you.")
                        .foregroundStyle(PostkeyTheme.textSecondary).font(.subheadline)
                    if AddressFormatting.hasValidChecksum(address) {
                        MiddleHighlightAddressView(address: address)
                    }
                    if let errorMessage { PostkeyBanner(.error, title: errorMessage) }
                    PostkeyPrimaryButton("Save contact", icon: "checkmark", action: addEntry)
                        .disabled(labelInput.isEmpty || address.isEmpty)
                }
            }
            .navigationTitle("New contact")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .onChange(of: labelInput) { _, _ in errorMessage = nil }
            .onChange(of: addressInput) { _, _ in errorMessage = nil }
        }
    }

    private func addEntry() {
        focusedField = nil
        let label = labelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !label.isEmpty else {
            errorMessage = "Enter a contact name."
            return
        }
        guard !AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode(label) else {
            errorMessage = "Try a name with English letters and numbers. Leave out emojis or accented characters."
            return
        }
        guard AddressFormatting.isValidEvmAddress(address), AddressFormatting.hasValidChecksum(address) else {
            errorMessage = "Check the complete 42-character address, including the 0x prefix and capital letters."
            return
        }
        do {
            try container.policyStore.addAddressBookEntry(
                AddressBookEntry(label: label, address: address, isExternalVault: isExternalVault)
            )
            container.authLog.append(eventType: "ADDRESS_BOOK_ADDED",
                summary: "Saved '\(label)' (\(address)) externalVault=\(isExternalVault)")
            onSave(label)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
