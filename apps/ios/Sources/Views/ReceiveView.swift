import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// Phone-Only Receive / Deposit Address Screen (DESIGN.md §2).
///
/// SECURITY INVARIANTS:
/// - Deposit QR is rendered STRICTLY locally on the phone from the locally derived pocket address.
/// - NEVER delegated to the Worker-served MCP widget (prevents compromised-Worker address-swap theft).
/// - Standard Pocket deposit QR is LOCKED until the mandatory offline Recovery Kit restore test passes!
public struct ReceiveView: View {
    public let container: AppContainer
    @State private var copiedAddress: Bool = false

    private let ciContext = CIContext()

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    if let pocket = container.policyStore.pocketConfig {
                        if !pocket.isBackupVerified {
                            lockedUntilBackupVerifiedCard
                        } else {
                            verifiedDepositCard(pocket: pocket)
                        }
                    } else {
                        ContentUnavailableView(
                            "No Pocket Configured",
                            systemImage: "wallet.pass",
                            description: Text("Create or restore a pocket wallet first.")
                        )
                    }
                }
                .padding()
            }
            .navigationTitle("Receive / Deposit")
        }
    }

    private var lockedUntilBackupVerifiedCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Funding Locked Until Backup Verified", systemImage: "lock.shield")
                .font(.headline)
                .foregroundStyle(.orange)
            Text("Per Postkey's non-custodial safety guarantee, you MUST complete the offline Argon2id Recovery Kit restore test before receiving funds into your Standard Pocket.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
    }

    private func verifiedDepositCard(pocket: PocketConfiguration) -> some View {
        VStack(spacing: 16) {
            VStack(spacing: 4) {
                Text(pocket.pocketMode.displayName)
                    .font(.headline)
                Text("Phone-Verified Deposit Address (Base / Arbitrum / EVM)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let qrImage = generateQRCode(from: pocket.pocketAddress) {
                Image(uiImage: qrImage)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 220, height: 220)
                    .padding(14)
                    .background(Color.white, in: RoundedRectangle(cornerRadius: 16))
                    .shadow(color: .black.opacity(0.08), radius: 6)
            }

            MiddleHighlightAddressView(address: pocket.pocketAddress, emphasizeMiddle: false)
                .padding()
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))

            Button {
                UIPasteboard.general.string = pocket.pocketAddress
                copiedAddress = true
            } label: {
                Label(copiedAddress ? "Copied Pocket Address" : "Copy Checksummed Address", systemImage: copiedAddress ? "checkmark" : "doc.on.doc")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)

            if let ledger = pocket.ledgerBackupOwnerAddress {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Backup Recovery Owner (Ledger Stax)")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    Text(ledger)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
            }

            VStack(alignment: .leading, spacing: 6) {
                Label("Why Deposit QRs Live ONLY On Your Phone", systemImage: "info.circle")
                    .font(.caption.bold())
                Text("Postkey intentionally never shows deposit QR codes inside AI chat widgets. If your Cloudflare Worker were ever compromised, it could swap a widget QR to an attacker's address. Always fund ONLY the address verified directly on this screen, and fund ONLY your bounded Agent Pocket amount.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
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
