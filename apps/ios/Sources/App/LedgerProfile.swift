import Foundation
import Observation
import SwiftUI

enum LedgerProfileError: LocalizedError {
    case ledgerOnly, unreadable, paymentInProgress, invalidName, duplicateName, archived, active, saveFailed

    var errorDescription: String? {
        switch self {
        case .ledgerOnly:
            return "Open a standard wallet to use a Postkey backup."
        case .unreadable:
            return "Couldn’t read the saved wallets on this iPhone. Unlock your phone and try again. Your wallets were left untouched."
        case .paymentInProgress:
            return "Finish the current payment before changing wallets."
        case .invalidName:
            return "Choose a short wallet name of up to 40 characters. Never include recovery words or keys."
        case .duplicateName:
            return "That name is already in use. Choose a different wallet name."
        case .archived:
            return "Unarchive this wallet before opening it."
        case .active:
            return "Open another wallet before archiving this one."
        case .saveFailed:
            return "Couldn’t save the change. Check the available storage on this iPhone and try again."
        }
    }
}

struct WalletProfileRow: Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let address: String?
    let isLedger: Bool
    let isArchived: Bool
    let isReady: Bool
    let isActive: Bool
}

/// Wallet names and selection live in one atomic index. The original and
/// Ledger wallets keep their existing files and Keychain identifiers. Every
/// added standard wallet gets an immutable UUID, independent of its name.
@MainActor
@Observable
final class LedgerProfile {
    private struct Entry: Codable {
        let id: String
        var name: String
        var archived = false
    }

    private struct Catalog: Codable {
        let version: Int
        var entries: [Entry]
        var selected: String
        var previous: String?

        init() {
            version = 1
            entries = [Entry(id: "primary", name: "My wallet"), Entry(id: "ledger", name: "Ledger wallet")]
            selected = "primary"
        }
    }

    private static let selectionKey = "org.postkey.activeLedgerProfile.v2"
    private static let policyFile = "local-policy-state.json"
    private let defaults: UserDefaults
    private let policyURL: URL
    private let directory: URL
    private let makeSecondary: @MainActor (LocalPolicyStore) -> AppContainer
    private let makeStandard: @MainActor (UUID, LocalPolicyStore) -> AppContainer
    private var catalog = Catalog()
    private var indexReadable = true
    private var policies: [String: LocalPolicyStore] = [:]
    private var containers: [String: AppContainer] = [:]
    private(set) var container: AppContainer
    var switchError: String?

    var activeID: String { catalog.selected }
    var activeName: String { catalog.entries.first { $0.id == activeID }?.name ?? "My wallet" }
    var isSecondary: Bool { activeID == "ledger" }
    var hasLedger: Bool { policies["ledger"]?.pocketConfig?.pocketMode == .smartAccountP256 }
    var isAddingWallet: Bool {
        UUID(uuidString: activeID) != nil && container.policyStore.pocketConfig?.isBackupVerified != true
    }
    var canReturn: Bool {
        container.policyStore.pocketConfig?.isBackupVerified != true && returnID != nil
    }

    var wallets: [WalletProfileRow] {
        catalog.entries.compactMap { item in
            let config = policies[item.id]?.pocketConfig
            if item.id == "ledger", !isSecondary, !hasLedger { return nil }
            return WalletProfileRow(
                id: item.id, name: item.name, address: config?.pocketAddress,
                isLedger: item.id == "ledger" || config?.pocketMode == .smartAccountP256,
                isArchived: item.archived, isReady: config?.isBackupVerified == true,
                isActive: item.id == activeID
            )
        }
    }

    private var returnID: String? {
        let choices = wallets.filter { !$0.isActive && !$0.isArchived }
        return choices.first { $0.id == catalog.previous }?.id ?? choices.first { $0.isReady }?.id ?? choices.first?.id
    }

    nonisolated static func keySuffix(_ ledger: Bool, _ standard: UUID?) -> String {
        if ledger { return ".ledger.v2" }
        return standard.map { ".standard." + $0.uuidString } ?? ""
    }

    nonisolated static func storageURL(_ filename: String) -> URL {
        URL.applicationSupportDirectory
            .appending(path: "Postkey/Ledger-v2", directoryHint: .isDirectory)
            .appendingPathComponent(filename)
    }

    private nonisolated static var standardDirectory: URL {
        URL.applicationSupportDirectory.appending(path: "Postkey/Wallets-v1", directoryHint: .isDirectory)
    }

    nonisolated static func standardStorageURL(_ id: UUID, _ filename: String) -> URL {
        standardDirectory.appendingPathComponent(id.uuidString, isDirectory: true).appendingPathComponent(filename)
    }

    private var indexURL: URL { directory.appendingPathComponent("index.json") }
    private func policyFileURL(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString, isDirectory: true).appendingPathComponent(Self.policyFile)
    }

    init(primary: AppContainer = AppContainer(), defaults: UserDefaults = .standard,
         policyURL: URL = LedgerProfile.storageURL("local-policy-state.json"),
         storageDirectory: URL? = nil,
         makeSecondary: @escaping @MainActor (LocalPolicyStore) -> AppContainer = { policy in
             AppContainer(policyStore: policy, ledgerProfile: true)
         },
         makeStandard: @escaping @MainActor (UUID, LocalPolicyStore) -> AppContainer = { id, policy in
             AppContainer(policyStore: policy, standardProfileID: id)
         }) {
        self.container = primary
        self.defaults = defaults
        self.policyURL = policyURL
        self.directory = storageDirectory ?? (policyURL == Self.storageURL(Self.policyFile)
            ? Self.standardDirectory
            : policyURL.deletingLastPathComponent().appendingPathComponent("Wallets-v1", isDirectory: true))
        self.makeSecondary = makeSecondary
        self.makeStandard = makeStandard
        primary.isSelectedWallet = true
        containers["primary"] = primary
        register(primary.policyStore, id: "primary")
        do {
            if FileManager.default.fileExists(atPath: policyURL.path) {
                let policy = LocalPolicyStore(storageURL: policyURL)
                guard policy.pocketConfig?.pocketMode == .smartAccountP256 else { throw LedgerProfileError.unreadable }
                register(policy, id: "ledger")
            }
            if FileManager.default.fileExists(atPath: indexURL.path) {
                let saved = try JSONDecoder().decode(Catalog.self, from: Data(contentsOf: indexURL))
                let ids = Set(saved.entries.map(\.id))
                guard saved.version == 1, ids.count == saved.entries.count, ids.isSuperset(of: ["primary", "ledger"]),
                      saved.entries.contains(where: { $0.id == saved.selected && !$0.archived }),
                      saved.entries.allSatisfy({ Self.cleanedName($0.name) == $0.name }),
                      Set(saved.entries.map { Self.nameKey($0.name) }).count == ids.count else {
                    throw LedgerProfileError.unreadable
                }
                for id in ids.subtracting(["primary", "ledger"]) {
                    guard let uuid = UUID(uuidString: id), uuid.uuidString == id else { throw LedgerProfileError.unreadable }
                    let file = policyFileURL(uuid)
                    guard FileManager.default.fileExists(atPath: file.path) else { throw LedgerProfileError.unreadable }
                    let policy = LocalPolicyStore(storageURL: file)
                    guard policy.pocketConfig?.pocketMode == .standardEOA || Self.isEmpty(policy) else {
                        throw LedgerProfileError.unreadable
                    }
                    register(policy, id: id)
                }
                catalog = saved
            } else if defaults.bool(forKey: Self.selectionKey), hasLedger {
                // Migrate the original two-wallet preference without moving a single wallet file.
                catalog.selected = "ledger"
                catalog.previous = "primary"
            }
            if activeID != "primary" {
                container = try resolve(activeID)
                container.isSelectedWallet = true
                primary.isSelectedWallet = false
                primary.stopLiveServices()
            }
        } catch {
            // Never replace an unreadable index with a fresh one or reuse a missing profile.
            indexReadable = false
            catalog = Catalog()
            switchError = LedgerProfileError.unreadable.localizedDescription
        }
    }

    private func register(_ policy: LocalPolicyStore, id: String) {
        policies[id] = policy
        policy.otherWalletName = { [weak self] address in
            guard let self, self.indexReadable else { return "a wallet that couldn’t be read" }
            return self.walletName(forAddress: address, excluding: id)
        }
    }

    func walletName(forAddress address: String) -> String? {
        walletName(forAddress: address, excluding: activeID)
    }

    private func walletName(forAddress address: String, excluding ownID: String) -> String? {
        guard let normalized = AddressFormatting.normalizeLowercase(address) else { return nil }
        return catalog.entries.first { item in
            guard item.id != ownID, let other = policies[item.id]?.pocketConfig?.pocketAddress else { return false }
            return AddressFormatting.normalizeLowercase(other) == normalized
        }?.name
    }

    private static func isEmpty(_ policy: LocalPolicyStore) -> Bool {
        policy.pocketConfig == nil && policy.pairedWorker == nil && !policy.isLocallyFrozen
    }

    private static func cleanedName(_ value: String) -> String? {
        let name = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...40).contains(name.count), name.utf8.count <= 256,
              name.rangeOfCharacter(from: .controlCharacters) == nil,
              name.rangeOfCharacter(from: .newlines) == nil,
              name.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "、" }).count < 12 else { return nil }
        return name
    }

    private static func nameKey(_ name: String) -> String {
        name.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }

    private func validName(_ name: String, excluding id: String? = nil) throws -> String {
        guard let value = Self.cleanedName(name) else { throw LedgerProfileError.invalidName }
        guard !catalog.entries.contains(where: { $0.id != id && Self.nameKey($0.name) == Self.nameKey(value) }) else {
            throw LedgerProfileError.duplicateName
        }
        return value
    }

    @discardableResult
    func addStandard(name: String) -> Bool {
        guard canChange() else { return false }
        do {
            let label = try validName(name)
            let id = UUID()
            let file = policyFileURL(id)
            try Self.prepare(directory)
            try Self.prepare(file.deletingLastPathComponent())
            // Persist a real empty policy so a missing file on relaunch can never
            // be mistaken for a brand new setup in an existing wallet namespace.
            try JSONEncoder().encode(PersistedLocalPolicyState()).write(
                to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
            )
            var next = catalog
            next.entries.append(Entry(id: id.uuidString, name: label))
            let policy = LocalPolicyStore(storageURL: file)
            let target = makeStandard(id, policy)
            try activate(target, id: id.uuidString, next: next)
            register(policy, id: id.uuidString)
            containers[id.uuidString] = target
            return true
        } catch { return refuse(error) }
    }

    @discardableResult
    func renameWallet(id: String, name: String) -> Bool {
        guard canChange() else { return false }
        guard let position = catalog.entries.firstIndex(where: { $0.id == id }) else { return false }
        do {
            var next = catalog
            next.entries[position].name = try validName(name, excluding: id)
            try save(next)
            return true
        } catch { return refuse(error) }
    }

    @discardableResult
    func setArchived(id: String, archived: Bool) -> Bool {
        guard canChange() else { return false }
        guard !archived || (id != activeID && container.policyStore.pocketConfig?.isBackupVerified == true)
        else { return refuse(LedgerProfileError.active) }
        guard let position = catalog.entries.firstIndex(where: { $0.id == id }),
              policies[id]?.pocketConfig != nil else { return false }
        do {
            var next = catalog
            next.entries[position].archived = archived
            try save(next)
            return true
        } catch { return refuse(error) }
    }

    @discardableResult
    func returnToPrevious() -> Bool {
        guard canReturn, let id = returnID else { return false }
        return openWallet(id: id)
    }

    @discardableResult
    func switchToLedger() -> Bool { openWallet(id: "ledger") }

    @discardableResult
    func switchToPrimary() -> Bool { openWallet(id: "primary") }

    @discardableResult
    func openWallet(id: String) -> Bool {
        guard canChange(), let entry = catalog.entries.first(where: { $0.id == id }) else { return false }
        guard !entry.archived else { return refuse(LedgerProfileError.archived) }
        if activeID == id { return true }
        do {
            let target = try resolve(id)
            try activate(target, id: id, next: catalog)
            return true
        } catch { return refuse(error) }
    }

    private func resolve(_ id: String) throws -> AppContainer {
        if let loaded = containers[id] { return loaded }
        let target: AppContainer
        if id == "ledger" {
            try Self.prepare(policyURL.deletingLastPathComponent())
            let policy = policies[id] ?? LocalPolicyStore(storageURL: policyURL)
            if FileManager.default.fileExists(atPath: policyURL.path),
               policy.pocketConfig?.pocketMode != .smartAccountP256 {
                throw LedgerProfileError.unreadable
            }
            register(policy, id: id)
            target = makeSecondary(policy)
        } else if let uuid = UUID(uuidString: id), let policy = policies[id] {
            target = makeStandard(uuid, policy)
        } else {
            throw LedgerProfileError.unreadable
        }
        target.isSelectedWallet = false
        containers[id] = target
        return target
    }

    private func activate(_ target: AppContainer, id: String, next: Catalog) throws {
        let oldID = activeID
        let discardDraft = UUID(uuidString: oldID) != nil && Self.isEmpty(container.policyStore)
        var next = next
        next.selected = id
        next.previous = discardDraft ? nil : oldID
        if discardDraft { next.entries.removeAll { $0.id == oldID } }
        try save(next)
        container.isSelectedWallet = false
        container.stopLiveServices()
        target.isSelectedWallet = true
        container = target
        if discardDraft, let uuid = UUID(uuidString: oldID) {
            containers[oldID] = nil
            policies[oldID] = nil
            // Remove only a verified-empty draft. Never recursively delete wallet data.
            let file = policyFileURL(uuid)
            if let data = try? Data(contentsOf: file),
               let state = try? JSONDecoder().decode(PersistedLocalPolicyState.self, from: data),
               state.pocketConfig == nil, state.pairedWorker == nil, !state.localPanicFrozen {
                try? FileManager.default.removeItem(at: file)
            }
        }
    }

    private static func prepare(_ url: URL) throws {
        var url = url
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }

    private func canChange() -> Bool {
        guard indexReadable else { return refuse(LedgerProfileError.unreadable) }
        guard !container.isProcessingApproval else { return refuse(LedgerProfileError.paymentInProgress) }
        return true
    }

    private func save(_ next: Catalog) throws {
        try Self.prepare(directory)
        let data = try JSONEncoder().encode(next)
        try data.write(to: indexURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        catalog = next
        defaults.set(isSecondary, forKey: Self.selectionKey)
        switchError = nil
    }

    private func refuse(_ error: Error) -> Bool {
        switchError = ((error as? LedgerProfileError) ?? .saveFailed).localizedDescription
        return false
    }
}

extension EnvironmentValues {
    @Entry var ledgerProfile: LedgerProfile? = nil
}
