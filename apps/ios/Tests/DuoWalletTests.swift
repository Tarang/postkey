import XCTest
@testable import Postkey

final class DuoWalletTests: XCTestCase {
    func testCoverAndSlideOverUseOneScrollableColumn() {
        for width in [320, 365, 466, 590, 700] {
            let panes = PostkeyPanes(size: CGSize(width: width, height: 669), division: nil,
                                     regular: false, accessibility: false)
            XCTAssertFalse(panes.divided)
            XCTAssertNil(panes.primaryHeight)
            XCTAssertNil(panes.detailHeight)
            XCTAssertLessThan(panes.detailWidth, CGFloat(width))
        }
        let accessible = PostkeyPanes(size: CGSize(width: 820, height: 669), division: nil, regular: true, accessibility: true)
        XCTAssertFalse(accessible.divided)
    }

    func testUnfoldedAvoidsOffCenterDivisionAndSupportsBothOrientations() throws {
        let size = CGSize(width: 862, height: 669)
        let division = CGRect(x: 460, y: 0, width: 18, height: 669)
        let panes = PostkeyPanes(size: size, division: division, regular: true, accessibility: false)
        XCTAssertTrue(panes.horizontal)
        XCTAssertEqual(panes.detailHeight, size.height)
        let margin = (size.width - panes.primaryWidth - panes.detailWidth - panes.gap) / 2
        XCTAssertLessThan(margin + panes.primaryWidth, division.minX)
        XCTAssertGreaterThan(size.width - margin - panes.detailWidth, division.maxX)
        let book = PostkeyPanes(size: CGSize(width: 645, height: 922), division: nil,
                                regular: true, accessibility: false)
        XCTAssertTrue(book.horizontal)
        XCTAssertGreaterThanOrEqual(book.primaryWidth, 280)
        let table = PostkeyPanes(size: size, division: CGRect(x: 0, y: 310, width: 862, height: 30),
                                 regular: true, accessibility: true)
        XCTAssertTrue(table.stacked)
        XCTAssertFalse(table.horizontal)
        XCTAssertEqual(try XCTUnwrap(table.primaryHeight), 300)
        XCTAssertEqual(try XCTUnwrap(table.detailHeight), 319)
    }

    #if POSTKEY_CORE_FFI_LINKED
    @MainActor
    func testSelectedAccountPreviewRequiresExplicitSaveAndNeverReplacesAnExistingWallet() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let core = try UniFFIPostkeyCoreBridge()
        let keys = SpySpendingKeyStore()
        let app = AppContainer(coreBridge: core, spendingStore: keys, deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: LocalPolicyStore(storageURL: directory.appending(path: "wallet")),
            authLog: AuthorizationLogStore(coreBridge: core, storageURL: directory.appending(path: "history")),
            nonceTracker: NonceTrackerStore(storageURL: directory.appending(path: "nonce")))
        // Public BIP-39 interoperability fixture.
        let words = String(repeating: "abandon ", count: 11) + "about"
        XCTAssertThrowsError(try AccountImport.preview(core: core, words: words, account: 0))
        XCTAssertThrowsError(try AccountImport.preview(core: core, words: "invalid", account: 1))
        let first = try AccountImport.preview(core: core, words: words, account: 1)
        let second = try AccountImport.preview(core: core, words: words, account: 2)
        XCTAssertNotEqual(first.address, second.address)
        XCTAssertNil(app.policyStore.pocketConfig)
        XCTAssertEqual(keys.wrapCount, 0)
        try await first.save(into: app)
        XCTAssertEqual(app.policyStore.pocketConfig?.pocketAddress.lowercased(), first.address.lowercased())
        XCTAssertEqual(app.policyStore.pocketConfig?.isBackupVerified, true)
        XCTAssertNil(app.policyStore.pairedWorker)
        do {
            try await second.save(into: app)
            XCTFail("Must create a new profile for another wallet")
        } catch AccountImport.Issue.savedWallet {}
        XCTAssertEqual(keys.wrapCount, 1)
        XCTAssertEqual(app.policyStore.pocketConfig?.pocketAddress.lowercased(), first.address.lowercased())
    }
    #endif
}
