import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// This code contains only the address from the verified local wallet.
public struct ReceiveView: View {
    public let container: AppContainer
    @State private var copiedAddress = false
    private static let ciContext = CIContext()

    public var body: some View {
        Group {
            if let pocket = container.policyStore.pocketConfig, pocket.isBackupVerified {
                AdaptiveColumns {
                    depositPass(pocket.pocketAddress)
                } detail: {
                    addressDetails(pocket)
                }
            } else {
                AdaptivePageContainer {
                    ContentUnavailableView("Verify your backup", systemImage: "lock.fill",
                        description: Text("Finish the backup check to see your receiving address."))
                }
            }
        }
        .navigationTitle("Receive")
        .navigationBarTitleDisplayMode(.inline)
        .sensoryFeedback(.success, trigger: copiedAddress) { _, copied in copied }
        .task(id: copiedAddress) {
            guard copiedAddress else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            copiedAddress = false
        }
    }

    private func depositPass(_ address: String) -> some View {
        VStack(spacing: 18) {
            Label("Receive funds", systemImage: "arrow.down.left.circle.fill")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            if let qrImage = generateQRCode(from: address) {
                Image(uiImage: qrImage)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 262)
                    .padding(5)
                    .background(.white, in: RoundedRectangle(cornerRadius: 20))
                    .accessibilityLabel("Deposit QR code for your wallet address")
            } else {
                Text("QR code unavailable. Copy your address instead.")
            }
            Text("Scan with the wallet sending the money.")
                .font(.subheadline.weight(.medium))
                .fixedSize(horizontal: false, vertical: true)
        }
        .multilineTextAlignment(.center)
        .foregroundStyle(.white)
        .padding(22)
        .frame(maxWidth: .infinity)
        .background {
            ZStack {
                LinearGradient(colors: [PostkeyTheme.indigo, PostkeyTheme.ink],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                PostkeyWave().opacity(0.62).accessibilityHidden(true)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 30, style: .continuous))
    }

    @ViewBuilder private func addressDetails(_ pocket: PocketConfiguration) -> some View {
        PostkeyCard {
            Text("Your address").font(.title3.bold()).accessibilityAddTraits(.isHeader)
            MiddleHighlightAddressView(address: pocket.pocketAddress, emphasizeMiddle: false)
            PostkeyPrimaryButton(copiedAddress ? "Copied" : "Copy address",
                                 icon: copiedAddress ? "checkmark" : "doc.on.doc") {
                UIPasteboard.general.string = AddressFormatting.toChecksumAddress(pocket.pocketAddress) ?? pocket.pocketAddress
                copiedAddress = true
            }
        }

        VStack(alignment: .leading, spacing: 7) {
            Label("Before you send", systemImage: "checklist").font(.headline)
            Text("Select Base, Arbitrum or Ethereum in the sending wallet. Compare the full address with this screen and ignore deposit codes sent in chat.")
                .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(3)
            Text("To connect an app, scan the code in your browser with Postkey.")
                .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
        }
        .padding(.horizontal, 6)
        .fixedSize(horizontal: false, vertical: true)

        if let ledger = pocket.ledgerBackupOwnerAddress {
            PostkeyCard {
                DisclosureGroup("Ledger recovery address") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("For recovery only. Send deposits to your wallet address above.")
                            .font(.subheadline)
                        Text(verbatim: ledger).font(.system(.footnote, design: .monospaced))
                    }
                    .foregroundStyle(PostkeyTheme.textSecondary)
                    .padding(.top, 8)
                }
            }
        }
    }

    private func generateQRCode(from string: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data((AddressFormatting.toChecksumAddress(string) ?? string).utf8)
        filter.correctionLevel = "M"
        guard let image = filter.outputImage else { return nil }
        // Guarantee a quiet zone in modules, independent of window size and appearance.
        let output = image.composited(over: CIImage(color: .white)).cropped(to: image.extent.insetBy(dx: -4, dy: -4))
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 12, y: 12))
        guard let cgImage = Self.ciContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
