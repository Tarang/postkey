import Foundation

/// Input for a read-only balance check. Validate before holding pasted text in
/// state, saving it or contacting a provider.
enum PublicAddressCheck {
    static func validated(_ value: String) -> String? {
        guard value.utf8.count <= 80, value.utf8.allSatisfy({ $0 < 128 }),
              AddressFormatting.hasValidChecksum(value) else { return nil }
        return AddressFormatting.toChecksumAddress(value)
    }
}

/// This bookmark is deliberately separate from wallet configuration, recipients,
/// connected apps and backups. Only the address and a fixed label are stored.
struct PolygonWatch: Codable, Equatable, Sendable {
    enum Label: String, CaseIterable, Codable, Sendable {
        case polygon = "Polygon"
        case phantom = "Phantom"
        case ledger = "Ledger"
    }

    let address: String
    let label: Label
}

struct PolygonWatchStore: Sendable {
    enum WatchError: Error { case invalidAddress, sameWallet, unreadable }

    private let directory: URL

    init(directory: URL = URL.applicationSupportDirectory
        .appending(path: "Postkey/PolygonWatches", directoryHint: .isDirectory)) {
        self.directory = directory
    }

    /// Isolate the bookmark by the local wallet. A new wallet on the same
    /// installation must never show a previous wallet's address or balances.
    private func file(for wallet: String) throws -> URL {
        guard let own = PublicAddressCheck.validated(wallet) else { throw WatchError.invalidAddress }
        let name = Keccak256.hashHex(Data(own.utf8))
        return directory.appendingPathComponent(name + ".json")
    }

    private func validate(_ watch: PolygonWatch, for wallet: String) throws -> PolygonWatch {
        guard let address = PublicAddressCheck.validated(watch.address),
              let own = PublicAddressCheck.validated(wallet) else { throw WatchError.invalidAddress }
        guard address != own else { throw WatchError.sameWallet }
        return PolygonWatch(address: address, label: watch.label)
    }

    func load(for wallet: String) throws -> PolygonWatch? {
        let url = try file(for: wallet)
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            guard let data = try handle.read(upToCount: 257), data.count <= 256 else {
                throw WatchError.unreadable
            }
            return try validate(JSONDecoder().decode(PolygonWatch.self, from: data), for: wallet)
        } catch let error as CocoaError where error.code == .fileNoSuchFile || error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    @discardableResult
    func save(_ watch: PolygonWatch, for wallet: String) throws -> PolygonWatch {
        let value = try validate(watch, for: wallet)
        var folder = directory
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        // Exclude the directory before writing, including future atomic replacements.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        let data = try JSONEncoder().encode(value)
        try data.write(to: file(for: wallet), options: [.atomic, .completeFileProtection])
        return value
    }

    func remove(for wallet: String) throws {
        do {
            try FileManager.default.removeItem(at: file(for: wallet))
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            // Removing an already absent bookmark is harmless.
        }
    }
}
