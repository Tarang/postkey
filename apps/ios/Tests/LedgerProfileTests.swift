import XCTest
@testable import Postkey

final class LedgerProfileTests: XCTestCase {
    @MainActor
    func testDistinctDeviceSpendingBiometryAndDiskNamespacesForEachStandardWallet() async {
        let a = UUID(), b = UUID(), generation = UUID()
        let profiles: [UUID?] = [nil, a, b]
        XCTAssertEqual(Set(profiles.map { KeychainDeviceKeyStore(standardProfileID: $0).service }).count, 3)
        XCTAssertEqual(Set(profiles.map { BiometricRecoveryManager(standardProfileID: $0).domainStateStorageKey }).count, 3)
        let vaults = profiles.map { SecureEnclaveSpendingKeyStore(standardProfileID: $0, standardVaultID: generation) }
        XCTAssertEqual(Set(vaults.map(\.keychainService)).count, 3)
        XCTAssertEqual(Set(vaults.map(\.wrappingTag)).count, 3)
        XCTAssertEqual(vaults[1].wrappingTag,
                       SecureEnclaveSpendingKeyStore(standardProfileID: a, standardVaultID: generation).wrappingTag)
        XCTAssertNotEqual(vaults[1].wrappingTag, SecureEnclaveSpendingKeyStore(standardVaultID: a).wrappingTag)
        for file in ["local-policy-state.json", "nonces.json", "receipts.json"] {
            XCTAssertNotEqual(LedgerProfile.standardStorageURL(a, file), LedgerProfile.standardStorageURL(b, file))
            XCTAssertNotEqual(LedgerProfile.standardStorageURL(a, file), LedgerProfile.storageURL(file))
        }
    }

    @MainActor
    func testAdditionalStandardWalletSurvivesRelaunchWhileKeepingOriginalConnections() async throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let profiles = fixture.launch()
        let original = profiles.container
        let config = try XCTUnwrap(original.policyStore.pocketConfig)
        let firstDevice = try original.loadOrInitializeDeviceIdentity().deviceId
        let worker = PairedWorkerConfig(
            workerURL: try XCTUnwrap(URL(string: "https://wallet.example")), workerId: "worker",
            workerPubEd25519Base64Url: "ed", workerPubMlDsa65Base64Url: "mldsa",
            workerPubFingerprint: "fingerprint", deviceId: firstDevice, pocketId: "original",
            pairedAt: Date(timeIntervalSince1970: 123)
        )
        original.policyStore.savePairedWorker(worker)
        original.policyStore.activateLocalPanicFreeze(reason: "Only the original wallet")
        let before = try Data(contentsOf: fixture.primaryURL)

        XCTAssertTrue(profiles.addStandard(name: "  My wallet 2  "))
        let added = profiles.container
        let id = profiles.activeID
        XCTAssertFalse(profiles.isSecondary)
        XCTAssertTrue(profiles.isAddingWallet)
        XCTAssertTrue(profiles.canReturn)
        XCTAssertEqual(profiles.activeName, "My wallet 2")
        XCTAssertFalse(original.isSelectedWallet)
        XCTAssertTrue(added.isSelectedWallet)
        XCTAssertNil(added.policyStore.pairedWorker)
        XCTAssertFalse(added.policyStore.isLocallyFrozen)
        XCTAssertNotEqual(try added.loadOrInitializeDeviceIdentity().deviceId, firstDevice)
        XCTAssertEqual(profiles.walletName(forAddress: "0x" + String(repeating: "A", count: 40)), "My wallet")

        var duplicate = config
        duplicate.standardVaultID = UUID()
        XCTAssertThrowsError(try added.commitStandardWallet(duplicate, replacing: nil)) { error in
            guard case WalletCommitError.duplicate("My wallet") = error else { return XCTFail("Expected a duplicate") }
        }
        XCTAssertNil(added.policyStore.pocketConfig)
        XCTAssertEqual((added.spendingStore as? SpySpendingKeyStore)?.removedGenerations, [duplicate.standardVaultID])
        var second = Self.wallet(.standardEOA, digit: "c")
        second.standardVaultID = UUID()
        XCTAssertTrue(try added.commitStandardWallet(second, replacing: nil))
        XCTAssertFalse(profiles.isAddingWallet)
        XCTAssertFalse(profiles.canReturn)
        XCTAssertEqual(original.policyStore.otherWalletName?(second.pocketAddress), "My wallet 2")
        XCTAssertNil(added.policyStore.otherWalletName?(second.pocketAddress))
        XCTAssertFalse(profiles.setArchived(id: id, archived: true))
        XCTAssertTrue(profiles.renameWallet(id: id, name: "Travel"))
        XCTAssertTrue(profiles.setArchived(id: "primary", archived: true))
        XCTAssertFalse(profiles.openWallet(id: "primary"))
        XCTAssertEqual(profiles.walletName(forAddress: config.pocketAddress), "My wallet")
        XCTAssertEqual(try Data(contentsOf: fixture.primaryURL), before)

        let restored = fixture.launch()
        XCTAssertEqual(restored.activeID, id)
        XCTAssertEqual(restored.activeName, "Travel")
        XCTAssertEqual(restored.container.policyStore.pocketConfig, second)
        XCTAssertTrue(restored.wallets.contains { $0.id == "primary" && $0.isArchived })
        XCTAssertTrue(restored.setArchived(id: "primary", archived: false))
        XCTAssertTrue(restored.switchToPrimary())
        XCTAssertEqual(restored.container.policyStore.pairedWorker, worker)
        XCTAssertTrue(restored.container.policyStore.isLocallyFrozen)
        XCTAssertEqual(try Data(contentsOf: fixture.primaryURL), before)
        XCTAssertTrue(restored.openWallet(id: id))
        XCTAssertNil(restored.container.policyStore.pairedWorker)
    }

    @MainActor
    func testBackupWithAnotherAddressCannotOverwriteVerifiedWalletButCanFinishEmptySetup() async throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let profiles = fixture.launch()
        let original = profiles.container
        let verified = try XCTUnwrap(original.policyStore.pocketConfig)
        let before = try Data(contentsOf: fixture.primaryURL)
        var other = Self.wallet(.standardEOA, digit: "c")
        other.standardVaultID = UUID()
        XCTAssertThrowsError(try original.commitStandardWallet(other, replacing: verified)) { error in
            guard case WalletCommitError.addInstead = error else { return XCTFail("Expected Add wallet guidance") }
        }
        XCTAssertEqual(original.policyStore.pocketConfig, verified)
        XCTAssertEqual(try Data(contentsOf: fixture.primaryURL), before)
        XCTAssertEqual((original.spendingStore as? SpySpendingKeyStore)?.removedGenerations, [other.standardVaultID])

        XCTAssertTrue(profiles.addStandard(name: "Second"))
        var pending = Self.wallet(.standardEOA, digit: "d")
        pending.isBackupVerified = false
        pending.standardVaultID = UUID()
        try profiles.container.policyStore.saveStandardWallet(pending)
        other.standardVaultID = UUID()
        XCTAssertTrue(try profiles.container.commitStandardWallet(other, replacing: pending))
        XCTAssertEqual(profiles.container.policyStore.pocketConfig, other)
        var stale = verified
        stale.standardVaultID = UUID()
        XCTAssertThrowsError(try original.commitStandardWallet(stale, replacing: verified)) { error in
            guard case WalletCommitError.walletChanged = error else { return XCTFail("Expected inactive wallet guard") }
        }
        XCTAssertEqual(try Data(contentsOf: fixture.primaryURL), before)
    }

    @MainActor
    func testLegacyLedgerSelectionAndReturnFromAddedStandardSurviveRestart() async throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let ledger = fixture.directory.appendingPathComponent("ledger", isDirectory: true)
        try FileManager.default.createDirectory(at: ledger, withIntermediateDirectories: true)
        let file = ledger.appendingPathComponent("local-policy-state.json")
        let smart = Self.wallet(.smartAccountP256)
        LocalPolicyStore(storageURL: file).savePocketConfiguration(smart)
        let ledgerData = try Data(contentsOf: file)
        fixture.defaults.set(true, forKey: "org.postkey.activeLedgerProfile.v2")
        let profiles = fixture.launch()
        XCTAssertTrue(profiles.isSecondary)
        XCTAssertTrue(profiles.hasLedger)
        XCTAssertEqual(profiles.container.policyStore.pocketConfig, smart)
        XCTAssertTrue(profiles.addStandard(name: "Travel"))
        XCTAssertEqual(profiles.walletName(forAddress: smart.pocketAddress), "Ledger wallet")
        let resumed = fixture.launch()
        XCTAssertFalse(resumed.isSecondary)
        XCTAssertTrue(resumed.canReturn)
        XCTAssertTrue(resumed.returnToPrevious())
        XCTAssertTrue(resumed.isSecondary)
        XCTAssertEqual(try Data(contentsOf: file), ledgerData)
        XCTAssertEqual(resumed.wallets.map(\.id), ["primary", "ledger"])
    }

    @MainActor
    func testDraftCanResumeOrCancelWithoutConsumingNameOrRemovingPendingVault() async throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let profiles = fixture.launch()
        XCTAssertFalse(profiles.addStandard(name: "mY WállEt"))
        XCTAssertFalse(profiles.addStandard(name: "  "))
        XCTAssertFalse(profiles.addStandard(name: "hello\nworld"))
        XCTAssertFalse(profiles.addStandard(name: String(repeating: "x", count: 41)))
        XCTAssertTrue(profiles.addStandard(name: "Wallet 2"))
        let empty = profiles.activeID
        let resumed = fixture.launch()
        XCTAssertEqual(resumed.activeID, empty)
        XCTAssertTrue(resumed.returnToPrevious())
        XCTAssertEqual(resumed.wallets.map(\.id), ["primary"])
        XCTAssertFalse(resumed.openWallet(id: empty))
        XCTAssertTrue(resumed.addStandard(name: "Wallet 2"))
        let pendingID = resumed.activeID
        XCTAssertNotEqual(pendingID, empty)
        var pending = Self.wallet(.standardEOA, digit: "c")
        pending.isBackupVerified = false
        pending.standardVaultID = UUID()
        try resumed.container.policyStore.saveStandardWallet(pending)
        let reopened = fixture.launch()
        XCTAssertTrue(reopened.isAddingWallet)
        XCTAssertTrue(reopened.returnToPrevious())
        XCTAssertTrue(reopened.wallets.contains { $0.id == pendingID && !$0.isReady })
        XCTAssertTrue(reopened.openWallet(id: pendingID))
        XCTAssertEqual(reopened.container.policyStore.pocketConfig, pending)
        XCTAssertTrue(reopened.canReturn)
    }

    @MainActor
    func testFailedIndexWritesAndDamagedCatalogCannotOverwriteSelections() async throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let profiles = fixture.launch()
        XCTAssertTrue(profiles.addStandard(name: "Travel"))
        let active = profiles.container
        let index = fixture.directory.appending(path: "index.json")
        try FileManager.default.removeItem(at: index)
        try FileManager.default.createDirectory(at: index, withIntermediateDirectories: false)
        XCTAssertFalse(profiles.renameWallet(id: profiles.activeID, name: "Changed"))
        XCTAssertFalse(profiles.returnToPrevious())
        XCTAssertTrue(profiles.container === active)
        XCTAssertEqual(profiles.activeName, "Travel")
        try FileManager.default.removeItem(at: index)
        let damaged = Data("truncated".utf8)
        try damaged.write(to: index)
        let unableToRead = fixture.launch()
        XCTAssertNotNil(unableToRead.switchError)
        XCTAssertFalse(unableToRead.addStandard(name: "New wallet"))
        XCTAssertEqual(try Data(contentsOf: index), damaged)
    }

    @MainActor
    private struct Fixture {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "org.postkey.tests.profiles.\(UUID().uuidString)"
        let defaults: UserDefaults
        var primaryURL: URL { directory.appendingPathComponent("primary.json") }

        init() throws {
            defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try LocalPolicyStore(storageURL: primaryURL).saveStandardWallet(LedgerProfileTests.wallet(.standardEOA))
        }

        func launch() -> LedgerProfile {
            let primary = LedgerProfileTests.container(policy: LocalPolicyStore(storageURL: primaryURL), directory: directory)
            return LedgerProfile(primary: primary, defaults: defaults,
                                 policyURL: directory.appending(path: "ledger/local-policy-state.json"),
                                 storageDirectory: directory, makeSecondary: { policy in
                LedgerProfileTests.container(policy: policy, directory: directory.appendingPathComponent("ledger"))
            }, makeStandard: { id, policy in
                LedgerProfileTests.container(policy: policy, directory: directory.appendingPathComponent(id.uuidString))
            })
        }

        func cleanUp() {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
    }

    @MainActor
    func testLegacyIdentifiersStayInPlaceAndLedgerUsesDifferentKeychainServices() async {
        let primaryDevice = KeychainDeviceKeyStore()
        let ledgerDevice = KeychainDeviceKeyStore(ledgerProfile: true)
        XCTAssertEqual(primaryDevice.service, "org.postkey.wallet.device-identity")
        XCTAssertNotEqual(primaryDevice.service, ledgerDevice.service)

        let primary = SecureEnclaveSpendingKeyStore()
        let ledger = SecureEnclaveSpendingKeyStore(ledgerProfile: true)
        XCTAssertEqual(primary.keychainService, "org.postkey.wallet.spending")
        XCTAssertEqual(primary.wrappingTag, "org.postkey.spending.eoa.se-ecies-wrapper.v1")
        XCTAssertNotEqual(primary.keychainService, ledger.keychainService)
        XCTAssertNotEqual(primary.wrappingTag, ledger.wrappingTag)
        // The secondary profile cannot run standard wallet backup operations.
        XCTAssertThrowsError(try ledger.createStandardPocketWrappingKey())
        XCTAssertThrowsError(try ledger.storeSealedStandardVaultBlob(Data(), wrappedKek: Data()))
        XCTAssertThrowsError(try ledger.deleteAllSpendingKeys())

        let bio = BiometricRecoveryManager()
        let ledgerBio = BiometricRecoveryManager(ledgerProfile: true)
        XCTAssertEqual(bio.domainStateStorageKey, "org.postkey.biometry.evaluatedDomainState.v1")
        XCTAssertNotEqual(bio.domainStateStorageKey, ledgerBio.domainStateStorageKey)
        let storage = LedgerProfile.storageURL("receipts.json")
        XCTAssertEqual(storage.deletingLastPathComponent().lastPathComponent, "Ledger-v2")
        XCTAssertNotEqual(storage, LedgerProfile.storageURL("nonces.json"))
    }

    @MainActor
    func testSwitchingDoesNotReplacePocketOrShareDeviceAndFreezeState() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "org.postkey.tests.ledger.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
        let standardFile = directory.appendingPathComponent("original.json")
        let ledgerFile = directory.appending(path: "ledger/local-policy-state.json")
        let original = LocalPolicyStore(storageURL: standardFile)
        let primary = Self.container(policy: original, directory: directory)
        let standard = Self.wallet(.standardEOA)
        original.savePocketConfiguration(standard)
        original.activateLocalPanicFreeze(reason: "Original wallet only")
        let historicalState = try Data(contentsOf: standardFile)
        let firstID = try primary.loadOrInitializeDeviceIdentity().deviceId

        @MainActor func createProfiles() -> LedgerProfile {
            LedgerProfile(primary: primary, defaults: defaults, policyURL: ledgerFile) {
                Self.container(policy: $0, directory: ledgerFile.deletingLastPathComponent())
            }
        }
        let profiles = createProfiles()
        XCTAssertFalse(profiles.isSecondary)
        XCTAssertFalse(profiles.hasLedger)
        XCTAssertTrue(profiles.switchToLedger())
        XCTAssertTrue(profiles.isSecondary)
        XCTAssertFalse(profiles.hasLedger)
        let ledger = profiles.container
        XCTAssertNil(ledger.policyStore.pocketConfig)
        XCTAssertFalse(ledger.policyStore.isLocallyFrozen)
        XCTAssertNotEqual(try ledger.loadOrInitializeDeviceIdentity().deviceId, firstID)

        let smart = Self.wallet(.smartAccountP256)
        ledger.policyStore.savePocketConfiguration(smart)
        XCTAssertTrue(profiles.hasLedger)
        XCTAssertTrue(profiles.switchToPrimary())
        XCTAssertTrue(profiles.container === primary)
        XCTAssertEqual(profiles.container.policyStore.pocketConfig, standard)
        XCTAssertTrue(profiles.container.policyStore.isLocallyFrozen)
        XCTAssertEqual(try profiles.container.loadOrInitializeDeviceIdentity().deviceId, firstID)
        XCTAssertEqual(try Data(contentsOf: standardFile), historicalState)
        XCTAssertTrue(profiles.switchToLedger())
        XCTAssertTrue(profiles.container === ledger)

        let reloaded = createProfiles()
        XCTAssertTrue(reloaded.isSecondary)
        XCTAssertEqual(reloaded.container.policyStore.pocketConfig, smart)
        XCTAssertTrue(reloaded.switchToPrimary())
        XCTAssertFalse(createProfiles().isSecondary)
    }

    @MainActor
    func testUnreadableOrWrongWalletNeverRestartsLedgerSetup() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "org.postkey.tests.ledger.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
        let file = directory.appendingPathComponent("ledger.json")
        let primary = Self.container(policy: LocalPolicyStore(storageURL: directory.appendingPathComponent("primary.json")),
                                     directory: directory)
        let profiles = LedgerProfile(primary: primary, defaults: defaults, policyURL: file) {
            XCTFail("No secondary identity should be created")
            return Self.container(policy: $0, directory: directory)
        }
        let damaged = Data("truncated".utf8)
        try damaged.write(to: file)
        XCTAssertFalse(profiles.switchToLedger())
        XCTAssertNotNil(profiles.switchError)
        XCTAssertTrue(profiles.container === primary)
        XCTAssertEqual(try Data(contentsOf: file), damaged)
        LocalPolicyStore(storageURL: file).savePocketConfiguration(Self.wallet(.standardEOA))
        XCTAssertFalse(profiles.switchToLedger())
        XCTAssertFalse(profiles.isSecondary)
    }

    @MainActor
    private static func container(policy: LocalPolicyStore, directory: URL) -> AppContainer {
        AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(),
            spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policy,
            authLog: AuthorizationLogStore(coreBridge: DefaultPostkeyCoreBridge(), storageURL: directory.appendingPathComponent("receipts.json")),
            nonceTracker: NonceTrackerStore(storageURL: directory.appendingPathComponent("nonces.json"))
        )
    }

    private static func wallet(_ mode: PocketMode, digit: String? = nil) -> PocketConfiguration {
        PocketConfiguration(
            pocketMode: mode,
            pocketAddress: "0x" + String(repeating: digit ?? (mode == .standardEOA ? "a" : "b"), count: 40),
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil, smartAccountSaltHex: nil, isBackupVerified: true,
            createdAt: Date(timeIntervalSince1970: 1_730_000_000)
        )
    }
}
