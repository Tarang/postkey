import AVFoundation
import SwiftUI

/// Mutually Authenticated QR Pairing Scanner View (DESIGN.md §3.3).
/// Verifies Worker origin, challenge-response composite signature, commitment code match,
/// and signs wallet-key Proof-of-Possession before activating the device.
public struct PairingScannerView: View {
    @Bindable public var viewModel: PairingViewModel
    @State private var showManualEntry: Bool = false

    public var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                switch viewModel.step {
                case .scanQR:
                    scanSection
                case .awaitingCommitmentConfirmation(let qr, _, let localCode):
                    commitmentConfirmationView(qr: qr, code: localCode)
                case .paired(let worker):
                    pairedSummaryView(worker: worker)
                }

                if let err = viewModel.errorMessage {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                        .padding(.horizontal)
                }
            }
            .navigationTitle("Pair with Worker")
        }
    }

    private var scanSection: some View {
        VStack(spacing: 14) {
            Text("Scan the short-lived pairing QR printed by `postkey-admin init` on your trusted machine.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            CameraQRScannerView { scanned in
                Task { await viewModel.handleScannedQRString(scanned) }
            }
            .frame(height: 280)
            .clipShape(RoundedRectangle(cornerRadius: 16))
            .overlay(
                RoundedRectangle(cornerRadius: 16)
                    .strokeBorder(Color.accentColor, lineWidth: 2)
            )
            .padding(.horizontal)

            DisclosureGroup("Manual QR Payload Paste (Dev / Simulator)", isExpanded: $showManualEntry) {
                VStack(spacing: 8) {
                    TextEditor(text: $viewModel.manualQrInput)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 100)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.3)))
                    Button("Verify Worker & Start Handshake") {
                        Task { await viewModel.handleScannedQRString(viewModel.manualQrInput) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isBusy)
                }
            }
            .padding(.horizontal)

            Spacer()
        }
    }

    private func commitmentConfirmationView(qr: PairingQRPayload, code: String) -> some View {
        VStack(spacing: 18) {
            Label("Verify Pairing Commitment Code", systemImage: "checkmark.circle")
                .font(.title3.bold())

            Text("Confirm this exact commitment code matches your `postkey-admin` CLI terminal before signing your wallet proof-of-possession:")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            Text(code)
                .font(.system(size: 32, weight: .bold, design: .monospaced))
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))

            VStack(alignment: .leading, spacing: 6) {
                Text("Worker Origin: \(qr.workerUrl)")
                Text("Worker ID: \(qr.workerId)")
                Text("Pinned Key Fingerprint: \(qr.workerPubFingerprint)")
            }
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))

            Button {
                Task { await viewModel.confirmCommitmentAndActivate() }
            } label: {
                HStack {
                    if viewModel.isBusy { ProgressView().tint(.white) }
                    Text("Codes Match — Sign Wallet Proof & Activate")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding()
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isBusy)

            Button("Cancel", role: .destructive) {
                viewModel.cancelConfirmation()
            }
        }
        .padding()
    }

    private func pairedSummaryView(worker: PairedWorkerConfig) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Paired with Self-Hosted Worker", systemImage: "link.badge.plus")
                .font(.headline)
                .foregroundStyle(.green)
            Text("Origin: \(worker.workerURL.absoluteString)")
            Text("Worker ID: \(worker.workerId)")
            Text("Device ID: \(worker.deviceId)")
            Text("Pinned Key Fingerprint: \(worker.workerPubFingerprint)")
        }
        .font(.system(.caption, design: .monospaced))
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
        .padding()
    }
}

// MARK: - AVFoundation Live QR Scanner Wrapper

struct CameraQRScannerView: UIViewRepresentable {
    let onCodeScanned: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCodeScanned: onCodeScanned)
    }

    func makeUIView(context: Context) -> UIView {
        let view = UIView(frame: CGRect(x: 0, y: 0, width: 320, height: 280))
        view.backgroundColor = .secondarySystemBackground

        #if !targetEnvironment(simulator)
        let session = AVCaptureSession()
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return view
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return view }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(context.coordinator, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        context.coordinator.captureSession = session
        context.coordinator.previewLayer = preview

        DispatchQueue.global(qos: .userInitiated).async {
            session.startRunning()
        }
        #else
        let label = UILabel()
        label.text = "Camera QR Scanner (Use Manual Paste on Simulator)"
        label.textAlignment = .center
        label.numberOfLines = 0
        label.font = .preferredFont(forTextStyle: .footnote)
        label.textColor = .secondaryLabel
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            label.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 16),
            label.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -16)
        ])
        #endif

        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.previewLayer?.frame = uiView.bounds
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let onCodeScanned: (String) -> Void
        var captureSession: AVCaptureSession?
        var previewLayer: AVCaptureVideoPreviewLayer?
        private var hasDelivered = false

        init(onCodeScanned: @escaping (String) -> Void) {
            self.onCodeScanned = onCodeScanned
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard !hasDelivered,
                  let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  obj.type == .qr,
                  let value = obj.stringValue else {
                return
            }
            hasDelivered = true
            captureSession?.stopRunning()
            onCodeScanned(value)
        }
    }
}
