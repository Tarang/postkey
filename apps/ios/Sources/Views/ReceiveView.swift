import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// Phone-Only Receive / Deposit Address Screen (pushed inside parent `NavigationStack` — NO nested `NavigationStack`!).
///
/// SECURITY INVARIANTS PRESERVED 100%:
/// - Deposit QR is rendered STRICTLY locally on the phone from the locally derived wallet address.
/// - NEVER delegated to the Worker-served MCP widget (prevents compromised-server address-swap theft).
/// - Standard Wallet deposit QR stays strictly LOCKED until the mandatory offline backup test passes!
public struct ReceiveView: View {
    public let container: AppContainer
    @State private var copiedAddress: Bool = false

    private let ciContext = CIContext()

    public var body: some View {
        AdaptivePageContainer(spacing: 18) {
            if let pocket = container.policyStore.pocketConfig {
                if !pocket.isBackupVerified {
                    lockedUntilBackupVerifiedCard
                } else {
                    verifiedDepositCard(pocket: pocket)
                }
            } else {
                PostkeyCard {
                    Text("No wallet configured yet.")
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
        }
        .navigationTitle("Receive")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
    }

    private var lockedUntilBackupVerifiedCard: some View {
        PostkeyBanner(
            .warning,
            title: "Receive Locked Until Backup Verified",
            message: "Complete your quick backup password check before sending funds to this wallet."
        )
    }

    private func verifiedDepositCard(pocket: PocketConfiguration) -> some View {
        VStack(spacing: 18) {
            PostkeyCard {
                VStack(spacing: 14) {
                    VStack(spacing: 4) {
                        Text(pocket.pocketMode == .standardEOA ? "Standard Wallet" : "Smart Wallet")
                            .font(.headline)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                        Text("Base · Arbitrum · Ethereum")
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }

                    if let qrImage = generateQRCode(from: pocket.pocketAddress) {
                        Image(uiImage: qrImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 210, height: 210)
                            .padding(14)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    }

                    MiddleHighlightAddressView(address: pocket.pocketAddress, emphasizeMiddle: false)
                        .padding(12)
                        .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    PostkeyPrimaryButton(
                        copiedAddress ? "Address Copied" : "Copy Wallet Address",
                        icon: copiedAddress ? "checkmark" : "doc.on.doc",
                        tint: copiedAddress ? PostkeyTheme.emerald : PostkeyTheme.accent
                    ) {
                        UIPasteboard.general.string = pocket.pocketAddress
                        copiedAddress = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedAddress = false
                        }
                    }
                }
                .frame(maxWidth: .infinity)
            }

            if let ledger = pocket.ledgerBackupOwnerAddress {
                PostkeyCard {
                    Text("Ledger Recovery Backup")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    Text(ledger)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
            }

            PostkeyBanner(
                .info,
                title: "Verified directly on your iPhone",
                message: "Postkey never shows deposit QRs inside AI chat apps. Always fund only the address shown on this screen, and only with the spending balance you want AI agents to use."
            )
        }
    }

    private func generateQRCode(from string: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = ciContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
