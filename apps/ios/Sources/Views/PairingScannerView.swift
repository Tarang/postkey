import AVFoundation
import SwiftUI

/// Mutually Authenticated QR Pairing Scanner (pushed inside parent `NavigationStack` — NO nested `NavigationStack`!).
/// Verifies server origin, challenge-response composite signature, commitment code match,
/// and signs wallet Proof-of-Possession before activating the device.
public struct PairingScannerView: View {
    @Bindable public var viewModel: PairingViewModel
    @State private var showManualEntry: Bool = false

    public var body: some View {
        AdaptivePageContainer(spacing: 18) {
            switch viewModel.step {
            case .scanQR:
                scanSection
            case .awaitingCommitmentConfirmation(let qr, _, let localCode):
                commitmentConfirmationView(qr: qr, code: localCode)
            case .paired(let worker):
                pairedSummaryView(worker: worker)
            }

            if let err = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Pairing failed", message: err)
            }
        }
        .navigationTitle("Connect Server")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .toolbarColorScheme(.dark, for: .navigationBar)
    }

    private var scanSection: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Scan Server Pairing QR")
                    .font(.title2.bold())
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text("Point your camera at the short-lived pairing QR code printed by your Postkey server terminal.")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }

            CameraQRScannerView(
                isScanningEnabled: !viewModel.isBusy && viewModel.step == .scanQR
            ) { scanned in
                Task { await viewModel.handleScannedQRString(scanned) }
            }
            .frame(height: 280)
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(PostkeyTheme.cyan.opacity(0.75), lineWidth: 2)
            )

            PostkeyCard {
                DisclosureGroup("Paste Pairing Code Manually", isExpanded: $showManualEntry) {
                    VStack(spacing: 10) {
                        TextEditor(text: $viewModel.manualQrInput)
                            .font(.system(.caption, design: .monospaced))
                            .scrollContentBackground(.hidden)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                            .frame(height: 110)
                            .padding(8)
                            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 10))
                            .padding(.top, 6)

                        PostkeyPrimaryButton("Verify & Continue", icon: "checkmark.shield", isLoading: viewModel.isBusy) {
                            Task { await viewModel.handleScannedQRString(viewModel.manualQrInput) }
                        }
                        .disabled(viewModel.isBusy)
                    }
                }
                .foregroundStyle(PostkeyTheme.textSecondary)
            }
        }
    }

    private func commitmentConfirmationView(qr: PairingQRPayload, code: String) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            PostkeyCard(borderColor: PostkeyTheme.cyan.opacity(0.6)) {
                Label("Confirm Pairing Code", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.cyan)

                Text("Check that this 6-digit code matches your server terminal before unlocking Face ID to finish connecting:")
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textSecondary)

                Text(code)
                    .font(.system(size: 36, weight: .bold, design: .monospaced))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                    .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                VStack(alignment: .leading, spacing: 4) {
                    Text("Server: \(qr.workerUrl)")
                    Text("Server ID: \(qr.workerId)")
                }
                .font(.caption)
                .foregroundStyle(PostkeyTheme.textSecondary)
            }

            PostkeyPrimaryButton(
                "Codes Match — Finish Pairing",
                icon: "faceid",
                tint: PostkeyTheme.emerald,
                isLoading: viewModel.isBusy
            ) {
                Task { await viewModel.confirmCommitmentAndActivate() }
            }
            .disabled(viewModel.isBusy)

            PostkeySecondaryButton("Cancel", foreground: PostkeyTheme.coral) {
                viewModel.cancelConfirmation()
            }
        }
    }

    private func pairedSummaryView(worker: PairedWorkerConfig) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            PostkeyCard(borderColor: PostkeyTheme.emerald.opacity(0.6)) {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.title2)
                        .foregroundStyle(PostkeyTheme.emerald)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Server Connected")
                            .font(.headline)
                            .foregroundStyle(PostkeyTheme.textPrimary)
                        Text(worker.workerURL.host ?? worker.workerURL.absoluteString)
                            .font(.caption)
                            .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                }

                Divider().overlay(PostkeyTheme.border)

                VStack(alignment: .leading, spacing: 6) {
                    Text("MCP Link: \(worker.workerURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/mcp")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(PostkeyTheme.cyan)
                    Text("Server ID: \(worker.workerId)")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }

            PostkeySecondaryButton("Pair a Different Server", icon: "qrcode") {
                viewModel.cancelConfirmation()
            }
        }
    }
}

// MARK: - AVFoundation Live QR Scanner Wrapper (Permission-Aware, Foldable-Resizing, Auto-Cleanup)

final class CameraPreviewContainerView: UIView {
    var previewLayer: AVCaptureVideoPreviewLayer? {
        didSet {
            oldValue?.removeFromSuperlayer()
            if let previewLayer {
                previewLayer.frame = bounds
                layer.insertSublayer(previewLayer, at: 0)
            }
        }
    }

    let statusLabel: UILabel = {
        let label = UILabel()
        label.textAlignment = .center
        label.numberOfLines = 0
        label.font = .preferredFont(forTextStyle: .footnote)
        label.textColor = .secondaryLabel
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }()

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = UIColor(red: 0.082, green: 0.094, blue: 0.129, alpha: 1.0)
        addSubview(statusLabel)
        NSLayoutConstraint.activate([
            statusLabel.centerXAnchor.constraint(equalTo: centerXAnchor),
            statusLabel.centerYAnchor.constraint(equalTo: centerYAnchor),
            statusLabel.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 18),
            statusLabel.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -18)
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { nil }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}

struct CameraQRScannerView: UIViewRepresentable {
    let isScanningEnabled: Bool
    let onCodeScanned: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCodeScanned: onCodeScanned)
    }

    func makeUIView(context: Context) -> CameraPreviewContainerView {
        let view = CameraPreviewContainerView()
        context.coordinator.isScanningEnabled = isScanningEnabled

        #if targetEnvironment(simulator)
        view.statusLabel.text = "Camera QR Scanner\n(Use Paste Pairing Code on Simulator)"
        #else
        view.statusLabel.text = "Starting camera…"
        context.coordinator.startCameraIfAuthorized(in: view)
        #endif

        return view
    }

    func updateUIView(_ uiView: CameraPreviewContainerView, context: Context) {
        context.coordinator.isScanningEnabled = isScanningEnabled
        uiView.previewLayer?.frame = uiView.bounds
    }

    static func dismantleUIView(_ uiView: CameraPreviewContainerView, coordinator: Coordinator) {
        coordinator.stopCamera()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
        private struct SessionBox: @unchecked Sendable {
            let session: AVCaptureSession
        }

        let onCodeScanned: (String) -> Void
        var isScanningEnabled: Bool = true
        private let sessionQueue = DispatchQueue(label: "org.postkey.wallet.camera.session", qos: .userInitiated)
        private var captureSession: AVCaptureSession?
        private var lastScanTime: Date = .distantPast
        private var isConfigured: Bool = false
        private var isDismantled: Bool = false

        init(onCodeScanned: @escaping (String) -> Void) {
            self.onCodeScanned = onCodeScanned
        }

        @MainActor
        func startCameraIfAuthorized(in view: CameraPreviewContainerView) {
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                configureAndStartSession(in: view)
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self, weak view] granted in
                    Task { @MainActor in
                        guard let self, let view, !self.isDismantled else { return }
                        if granted {
                            self.configureAndStartSession(in: view)
                        } else {
                            view.statusLabel.text = "Camera permission is off.\nEnable Camera in iPhone Settings or paste the pairing code below."
                        }
                    }
                }
            case .denied, .restricted:
                view.statusLabel.text = "Camera permission is off.\nEnable Camera in iPhone Settings or paste the pairing code below."
            @unknown default:
                view.statusLabel.text = "Camera unavailable — paste the pairing code below."
            }
        }

        @MainActor
        private func configureAndStartSession(in view: CameraPreviewContainerView) {
            guard !isConfigured, !isDismantled else { return }
            let session = AVCaptureSession()
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input) else {
                view.statusLabel.text = "Camera unavailable on this device — paste the pairing code below."
                return
            }
            session.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            view.previewLayer = preview
            view.statusLabel.text = ""
            captureSession = session
            isConfigured = true

            let box = SessionBox(session: session)
            sessionQueue.async {
                box.session.startRunning()
            }
        }

        @MainActor
        func stopCamera() {
            isDismantled = true
            guard let session = captureSession else { return }
            captureSession = nil
            isConfigured = false
            let box = SessionBox(session: session)
            sessionQueue.async {
                if box.session.isRunning {
                    box.session.stopRunning()
                }
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard isScanningEnabled,
                  Date().timeIntervalSince(lastScanTime) > 1.5,
                  let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  obj.type == .qr,
                  let value = obj.stringValue,
                  !value.isEmpty else {
                return
            }
            lastScanTime = Date()
            onCodeScanned(value)
        }
    }
}
