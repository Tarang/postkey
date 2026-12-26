import LocalAuthentication
import Security
import XCTest
@testable import Postkey

final class KeySeparationTests: XCTestCase {
    @MainActor
    func testRestoringLegacyVaultPublishesNewGenerationOnlyAfterAtomicWrite() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("wallet.json")
        let policy = LocalPolicyStore(storageURL: file)
        let store = SpySpendingKeyStore()
        let app = AppContainer(coreBridge: DefaultPostkeyCoreBridge(), spendingStore: store,
                               deviceKeyStore: InMemoryDeviceKeyStore(), policyStore: policy,
                               nonceTracker: NonceTrackerStore(storageURL: directory.appendingPathComponent("nonces")))
        let legacy = PocketConfiguration(
            pocketMode: .standardEOA, pocketAddress: "0x" + String(repeating: "a", count: 40),
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil, smartAccountSaltHex: nil,
            isBackupVerified: true, createdAt: Date(timeIntervalSince1970: 123)
        )
        policy.savePocketConfiguration(legacy)
        XCTAssertNil(LocalPolicyStore(storageURL: file).pocketConfig?.standardVaultID)
        let initialTag = SecureEnclaveSpendingKeyStore.standardSeTag
        XCTAssertEqual(SecureEnclaveSpendingKeyStore().wrappingTag, initialTag)
        var restored = legacy
        let generation = UUID()
        restored.standardVaultID = generation
        XCTAssertFalse(try app.commitStandardWallet(restored, replacing: legacy), "Same wallet keeps its app connections")
        XCTAssertEqual(store.selectedGeneration, generation)
        XCTAssertEqual(store.removedGenerations, [nil])
        let reloaded = LocalPolicyStore(storageURL: file)
        XCTAssertEqual(reloaded.pocketConfig, restored)
        let loaded = SecureEnclaveSpendingKeyStore(standardVaultID: reloaded.pocketConfig?.standardVaultID)
        XCTAssertEqual(loaded.wrappingTag, initialTag + "." + generation.uuidString)
        XCTAssertThrowsError(try app.commitStandardWallet(restored, replacing: legacy))
        XCTAssertEqual(store.removedGenerations, [nil], "Replaying a commit cannot erase the active slot")
    }

    @MainActor
    func testFailedRestoreWriteLeavesPriorGenerationSelectedAndRemovesOnlyStagedKey() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let liveFolder = directory.appendingPathComponent("live")
        try FileManager.default.createDirectory(at: liveFolder, withIntermediateDirectories: true)
        let file = liveFolder.appendingPathComponent("policy.json")
        let policy = LocalPolicyStore(storageURL: file)
        let store = SpySpendingKeyStore()
        let activeID = UUID()
        store.selectStandardVault(activeID)
        let original = PocketConfiguration(
            pocketMode: .standardEOA, pocketAddress: "0x" + String(repeating: "a", count: 40),
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil, smartAccountSaltHex: nil,
            standardVaultID: activeID, isBackupVerified: true, createdAt: Date(timeIntervalSince1970: 123)
        )
        policy.savePocketConfiguration(original)
        let lostMount = directory.appendingPathComponent("unavailable")
        try FileManager.default.moveItem(at: liveFolder, to: lostMount)
        let app = AppContainer(coreBridge: DefaultPostkeyCoreBridge(), spendingStore: store,
                               deviceKeyStore: InMemoryDeviceKeyStore(), policyStore: policy,
                               nonceTracker: NonceTrackerStore(storageURL: directory.appendingPathComponent("nonces")))
        var staged = original
        staged.standardVaultID = UUID()
        XCTAssertThrowsError(try app.commitStandardWallet(staged, replacing: original)) { error in
            guard case WalletCommitError.storageUnavailable = error else { return XCTFail("Expected disk write error") }
        }
        XCTAssertEqual(policy.pocketConfig, original)
        XCTAssertEqual(store.selectedGeneration, activeID)
        XCTAssertEqual(store.removedGenerations, [staged.standardVaultID])
        try FileManager.default.moveItem(at: lostMount, to: liveFolder)
        XCTAssertEqual(LocalPolicyStore(storageURL: file).pocketConfig, original)
    }

    func testStrictKeySeparationPolicies() {
        let spending = KeychainStorageAttributes.policy(for: .spendingKey)
        let deviceKem = KeychainStorageAttributes.policy(for: .deviceKem)
        let deviceAuth = KeychainStorageAttributes.policy(for: .deviceAuth)

        // Spending key MUST require per-operation biometryCurrentSet, WhenUnlockedThisDeviceOnly, NO sync, NO sharing, NO downgrade
        XCTAssertEqual(spending.accessibility, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertTrue(spending.requiresBiometryCurrentSet)
        XCTAssertFalse(spending.allowsSilentDowngrade)
        XCTAssertFalse(spending.synchronizable)
        XCTAssertFalse(spending.keychainSharingEnabled)
        XCTAssertTrue(KeyDomain.spendingKey.allowedInRecoveryBackup)

        // device-kem & device-auth MUST use AfterFirstUnlockThisDeviceOnly, NO biometry gate, NEVER backed up, independently rotatable
        for attrs in [deviceKem, deviceAuth] {
            XCTAssertEqual(attrs.accessibility, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
            XCTAssertFalse(attrs.requiresBiometryCurrentSet)
            XCTAssertFalse(attrs.synchronizable)
            XCTAssertFalse(attrs.keychainSharingEnabled)
        }
        XCTAssertFalse(KeyDomain.deviceKem.allowedInRecoveryBackup)
        XCTAssertFalse(KeyDomain.deviceAuth.allowedInRecoveryBackup)
        XCTAssertTrue(KeyDomain.deviceKem.isRotatableIndependently)
        XCTAssertTrue(KeyDomain.deviceAuth.isRotatableIndependently)
    }

    func testExactMandatedEciesAlgorithmAndFreshLAContext() {
        let store = SecureEnclaveSpendingKeyStore()
        XCTAssertEqual(store.eciesAlgorithm, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM)

        let ctx1 = SecureEnclaveSpendingKeyStore.makeFreshBiometricContext(localizedReason: "Approve tx #1")
        let ctx2 = SecureEnclaveSpendingKeyStore.makeFreshBiometricContext(localizedReason: "Approve tx #2")
        XCTAssertFalse(ctx1 === ctx2, "Every operation must use a fresh LAContext instance")
        XCTAssertEqual(ctx1.touchIDAuthenticationAllowableReuseDuration, 0)
        XCTAssertEqual(ctx2.touchIDAuthenticationAllowableReuseDuration, 0)
    }

    func testP256LowSNormalizationPreventsMalleability() throws {
        let r = Data(repeating: 0x11, count: 32)
        // High-s: n - 1 (definitely > n/2)
        var highS = P256SignatureNormalizer.curveOrderN
        highS[31] -= 1
        let rawHigh = r + Data(highS)
        XCTAssertFalse(P256SignatureNormalizer.isLowS(Data(highS)))

        let normalized = try P256SignatureNormalizer.normalizeRaw64(rawHigh)
        XCTAssertEqual(normalized.r, r)
        XCTAssertTrue(P256SignatureNormalizer.isLowS(normalized.s))
        // n - (n - 1) == 1
        var expectedOne = Data(repeating: 0x00, count: 32)
        expectedOne[31] = 0x01
        XCTAssertEqual(normalized.s, expectedOne)

        // Low-s remains untouched
        let normalizedAgain = try P256SignatureNormalizer.normalizeRaw64(r + expectedOne)
        XCTAssertEqual(normalizedAgain.s, expectedOne)

        // finalizeP256UserOp rejects high-s directly
        let bridge = DefaultPostkeyCoreBridge()
        let badSig = P256RawSignature(r: r, s: Data(highS))
        XCTAssertThrowsError(try bridge.finalizeP256UserOp(unsignedUserOpJson: "{}", signature: badSig)) { err in
            guard case SecurityError.p256SigningFailed = err else {
                return XCTFail("Expected p256SigningFailed, got \(err)")
            }
        }
    }

    func testBiometryInvalidationClassificationNeverSilentlyDowngrades() async {
        let errItemNotFound = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
        XCTAssertEqual(
            SecurityError.classifyBiometricOrKeychainError(errItemNotFound),
            .biometrySetChangedRequiresRecovery
        )

        let errAuthFailed = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
        XCTAssertEqual(
            SecurityError.classifyBiometricOrKeychainError(errAuthFailed),
            .biometrySetChangedRequiresRecovery
        )

        let errCanceled = NSError(domain: LAError.errorDomain, code: LAError.userCancel.rawValue)
        XCTAssertEqual(
            SecurityError.classifyBiometricOrKeychainError(errCanceled),
            .biometryCancelled
        )

        // Single failed Face ID scan MUST be retryable — NEVER falsely triggering permanent recovery!
        let errAuthMisread = NSError(domain: LAError.errorDomain, code: LAError.authenticationFailed.rawValue)
        XCTAssertEqual(
            SecurityError.classifyBiometricOrKeychainError(errAuthMisread),
            .biometryAuthenticationFailedRetryable
        )

        await MainActor.run {
            let defaults = UserDefaults(suiteName: "org.postkey.tests.bio.\(UUID().uuidString)")!
            let manager = BiometricRecoveryManager(defaults: defaults)
            // Start from valid enrolled hardware key state (simulators default to .biometryNotEnrolled)
            manager.markRecoveredWithFreshHardwareKey()
            XCTAssertFalse(manager.isSigningBlockedByBiometry)

            // Retryable scan misread MUST leave state == .valid and signing unblocked!
            manager.handleSecurityError(.biometryAuthenticationFailedRetryable)
            XCTAssertEqual(manager.state, .valid)
            XCTAssertFalse(manager.isSigningBlockedByBiometry)

            // Actual biometryCurrentSet invalidation blocks signing and surfaces recovery UX
            manager.handleSecurityError(.biometrySetChangedRequiresRecovery)
            XCTAssertTrue(manager.isSigningBlockedByBiometry)
            if case .biometryEnrollmentChanged = manager.state {
                // Expected explicit invalidation recovery state
            } else {
                XCTFail("Expected biometryEnrollmentChanged state")
            }
            XCTAssertTrue(manager.recoveryGuidance(for: .standardEOA).contains("biometryCurrentSet"))
            XCTAssertTrue(manager.recoveryGuidance(for: .smartAccountP256).contains("Ledger Stax"))
        }
    }

    func testHostAppInfoPlistIncludesFaceIDAndCameraUsageDescriptions() {
        let info = Bundle.main.infoDictionary
        let faceIdDesc = info?["NSFaceIDUsageDescription"] as? String
        let cameraDesc = info?["NSCameraUsageDescription"] as? String
        XCTAssertNotNil(faceIdDesc, "Info.plist MUST define NSFaceIDUsageDescription")
        XCTAssertFalse(faceIdDesc?.isEmpty ?? true)
        XCTAssertNotNil(cameraDesc, "Info.plist MUST define NSCameraUsageDescription")
        XCTAssertFalse(cameraDesc?.isEmpty ?? true)
    }

    func testFailClosedReleaseBridgeRefusesUnlinkedCryptoOperations() {
        let unlinked = FailClosedUnlinkedCoreBridge()
        XCTAssertThrowsError(try unlinked.generateEoaPocketWithRecoveryKit(passphrase: "twelve-char-pass"))
        XCTAssertThrowsError(try unlinked.generateDeviceIdentity(deviceId: "ios-1"))
    }

    func testSecureMemoryZeroizesBufferDeterministically() {
        var secret = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99])
        SecureMemory.zeroize(&secret)
        XCTAssertTrue(secret.isEmpty)
    }

    func testDeviceAuthAndKemRotationNeverTouchSpendingKeyStore() async throws {
        let spySpending = SpySpendingKeyStore()
        let memDevice = InMemoryDeviceKeyStore()
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        try await MainActor.run {
            let policy = LocalPolicyStore(storageURL: tempDir.appendingPathComponent("policy.json"))
            let nonces = NonceTrackerStore(storageURL: tempDir.appendingPathComponent("nonces.json"))
            let container = AppContainer(
                coreBridge: DefaultPostkeyCoreBridge(),
                spendingStore: spySpending,
                deviceKeyStore: memDevice,
                policyStore: policy,
                nonceTracker: nonces
            )

            // Initialize device identity, mute agent, panic freeze -> ZERO spending key calls!
            let handle1 = try container.loadOrInitializeDeviceIdentity()
            XCTAssertEqual(handle1.kemKeyVersion, 1)
            policy.setAgentMuted("agent-123", muted: true)
            policy.activateLocalPanicFreeze(reason: "Test offline freeze")

            XCTAssertEqual(spySpending.unwrapCount, 0)
            XCTAssertEqual(spySpending.signCount, 0)
            XCTAssertEqual(spySpending.wrapCount, 0)
        }
    }
}

// MARK: - Test Doubles

final class SpySpendingKeyStore: SpendingKeyStoreProtocol, @unchecked Sendable {
    let eciesAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    let storageAttributes: KeychainStorageAttributes = .policy(for: .spendingKey)

    var wrapCount = 0
    var unwrapCount = 0
    var signCount = 0
    var storedBlob: Data?
    var storedWrappedKek: Data?
    var shouldThrowBiometryInvalidated = false

    var selectedGeneration: UUID?
    var removedGenerations: [UUID?] = []
    func stageStandardVault(_ blob: Data, rawKek32: Data) throws -> UUID {
        try createStandardPocketWrappingKey()
        try storeSealedStandardVaultBlob(blob, wrappedKek: wrapVaultKeyWithSecureEnclave(rawKek32))
        return UUID()
    }

    func selectStandardVault(_ id: UUID?) { selectedGeneration = id }
    func removeStandardVault(_ id: UUID?) { removedGenerations.append(id) }

    func createStandardPocketWrappingKey() throws {}
    func wrapVaultKeyWithSecureEnclave(_ rawKek32: Data) throws -> Data {
        wrapCount += 1
        return rawKek32
    }
    func unwrapVaultKeyWithFreshBiometry(_ wrappedKek: Data, localizedReason: String) throws -> Data {
        unwrapCount += 1
        if shouldThrowBiometryInvalidated { throw SecurityError.biometrySetChangedRequiresRecovery }
        return wrappedKek
    }
    func storeSealedStandardVaultBlob(_ blob: Data, wrappedKek: Data) throws {
        storedBlob = blob
        storedWrappedKek = wrappedKek
    }
    func loadSealedStandardVault() throws -> (sealedBlob: Data, wrappedKek: Data) {
        guard let b = storedBlob, let w = storedWrappedKek else {
            throw SecurityError.spendingKeyNotInitialized
        }
        return (b, w)
    }
    func createSmartPocketP256Key() throws -> Data {
        Data(repeating: 0x04, count: 64)
    }
    func loadSmartPocketP256PublicKey() throws -> Data {
        Data(repeating: 0x04, count: 64)
    }
    func signSmartPocketDigest(_ digest32: Data, localizedReason: String) throws -> P256RawSignature {
        signCount += 1
        return P256RawSignature(r: Data(repeating: 0x22, count: 32), s: Data(repeating: 0x01, count: 32))
    }
    func signSmartPocketMessageSHA256(_ message: Data, localizedReason: String) throws -> P256RawSignature {
        signCount += 1
        return P256RawSignature(r: Data(repeating: 0x22, count: 32), s: Data(repeating: 0x01, count: 32))
    }
    func hasInitializedSpendingKey(mode: PocketMode) -> Bool { storedBlob != nil }
    func deleteAllSpendingKeys() throws { storedBlob = nil; storedWrappedKek = nil }
}

final class InMemoryDeviceKeyStore: DeviceKeyStoreProtocol, @unchecked Sendable {
    let kemStorageAttributes: KeychainStorageAttributes = .policy(for: .deviceKem)
    let authStorageAttributes: KeychainStorageAttributes = .policy(for: .deviceAuth)
    private var wrapKey = Data(repeating: 0xAB, count: 32)
    private var record: SealedDeviceIdentityRecord?

    func loadOrCreateDeviceWrappingKey32() throws -> Data { wrapKey }
    func saveSealedDeviceIdentity(_ record: SealedDeviceIdentityRecord) throws { self.record = record }
    func loadSealedDeviceIdentity() throws -> SealedDeviceIdentityRecord {
        guard let record else { throw SecurityError.deviceIdentityNotInitialized }
        return record
    }
    func wipeDeviceIdentity() throws { record = nil }
}
