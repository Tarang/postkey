import AVFoundation
import SwiftUI
import PhotosUI
import CoreImage
import Vision

public struct PairingScannerView: View {
    // Keep the verified request mounted across rotations and folds.
    @State private var viewModel: PairingViewModel
    @State private var screenshot: PhotosPickerItem?
    @State private var visible = false
    @State private var cameraDenied = AVCaptureDevice.authorizationStatus(for: .video) == .denied
    @Environment(\.dismiss) private var dismiss
    @Environment(\.postkeyTab) private var tab
    @Environment(\.scenePhase) private var phase

    public init(viewModel: PairingViewModel) {
        _viewModel = State(initialValue: viewModel)
    }

    public var body: some View {
        ZStack {
            switch viewModel.step {
            case .scanQR:
                scanner
            case .awaitingCommitmentConfirmation(let qr, let challenge, _):
                if let request = challenge.consent {
                    review(request, firstLink: true, expires: min(request.expiresAt, challenge.expiresAt))
                } else {
                    ownerLink(qr, expires: challenge.expiresAt)
                }
            case .reviewLink(let request):
                review(request, firstLink: false, expires: request.expiresAt)
            case .paired:
                result
            }
        }
        .navigationTitle(viewModel.pendingLink == nil ? "Connect an app" : "Review access")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(viewModel.isBusy)
        .toolbar(.visible, for: .navigationBar)
        .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
        .onAppear { visible = true }
        .onDisappear {
            // Tabs can retain the navigation destination while it is offscreen.
            visible = false
        }
        .onChange(of: phase) { _, phase in
            if phase == .active {
                cameraDenied = AVCaptureDevice.authorizationStatus(for: .video) == .denied
            }
        }
        .sensoryFeedback(.success, trigger: viewModel.linkedApp?.id) { _, id in id != nil }
    }

    private var scanner: some View {
        AdaptiveColumns {
            PostkeyHeading("Scan QR code", subtitle: "Point your camera at the code in your browser.")
            camera
            if let error = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn’t read this request", message: error)
                scanAgain
            } else if viewModel.isBusy || screenshot != nil {
                ProgressView("Checking request…").frame(maxWidth: .infinity)
            }
        } detail: {
            PostkeyCard {
                Label("QR code on this iPhone?", systemImage: "iphone")
                    .font(.headline).foregroundStyle(PostkeyTheme.accent)
                Text("Take a screenshot of your connection page and choose it here. Keep the code private.")
                    .foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                PhotosPicker(selection: $screenshot, matching: .images) {
                    Label("Choose a screenshot", systemImage: "photo")
                        .font(.headline).frame(maxWidth: .infinity, minHeight: 48)
                        .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 15))
                }
            }.disabled(viewModel.isBusy || screenshot != nil)
        }
        .task(id: screenshot) {
            guard let item = screenshot else { return }
            defer { if screenshot == item { screenshot = nil } }
            let data = try? await item.loadTransferable(type: Data.self)
            let value = await Task.detached(priority: .userInitiated) {
                data.flatMap(ConnectionScreenshot.read)
            }.value
            guard !Task.isCancelled, visible, screenshot == item else { return }
            if let value {
                await viewModel.handleScannedQRString(value)
            } else {
                viewModel.errorMessage = "Choose a screenshot showing one complete QR code."
            }
        }
    }

    @ViewBuilder private var camera: some View {
        if cameraDenied, let settings = URL(string: UIApplication.openSettingsURLString) {
            PostkeyBanner(.warning, title: "Camera access is off", message: "Allow camera access in Settings to scan a QR code.")
            Link("Open camera settings", destination: settings).frame(minHeight: 44)
        } else {
            ZStack {
                PostkeyTheme.ink
                if visible && phase == .active {
                    CameraQRScannerView(isScanningEnabled: screenshot == nil && !viewModel.isBusy && viewModel.errorMessage == nil) { value in
                        Task { await viewModel.handleScannedQRString(value) }
                    }
                }
                ScannerCorners()
                    .stroke(PostkeyTheme.periwinkle, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .shadow(color: PostkeyTheme.ink.opacity(0.55), radius: 2)
                    .padding(20).allowsHitTesting(false).accessibilityHidden(true)
            }
            .frame(height: 292)
            .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
            .accessibilityElement(children: .combine)
            .accessibilityLabel("QR scanner")
            .privacySensitive()
        }
    }

    private func safe(_ text: String) -> String {
        AntiPoisoningAnalyzer.sanitizeUntrustedText(text, maxLength: 512)
    }

    private func appName(_ request: PendingOAuthConsentDTO) -> String {
        request.isGrokBot ? "Grok Bot" : safe(request.clientName)
    }

    private func review(_ request: PendingOAuthConsentDTO, firstLink: Bool, expires: Int64) -> some View {
        AdaptiveColumns {
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: appName(request))
                    .font(.system(.largeTitle, design: .rounded, weight: .bold))
                    .accessibilityAddTraits(.isHeader)
                if request.isGrokBot {
                    Text("Registered as \(safe(request.clientName))").font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            comparisonCode(request.verificationCode ?? "")
            VStack(alignment: .leading, spacing: 7) {
                Text("Returns to").font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                Text(verbatim: safe(request.redirectHost))
                    .font(.body.monospaced().weight(.semibold))
                    .environment(\.layoutDirection, .leftToRight)
                Text("Only continue if you started this connection, recognize the address and see the same code in your browser.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
            }.fixedSize(horizontal: false, vertical: true)
        } detail: {
            PostkeyCard {
                Text("Requested access").font(.headline).accessibilityAddTraits(.isHeader)
                ForEach(request.scopes.indices, id: \.self) { index in
                    let value = request.scopes[index]
                    Label {
                        Text(AllowedAgentScope(rawValue: value)?.humanDescription ?? safe(value))
                    } icon: {
                        Image(systemName: "checkmark").foregroundStyle(PostkeyTheme.accent)
                    }.font(.subheadline)
                }
                Divider()
                Label("You still approve each payment.", systemImage: "lock.fill")
                    .font(.subheadline.weight(.medium)).foregroundStyle(PostkeyTheme.accent)
            }
            actions(expires: expires, firstLink: firstLink,
                    title: firstLink ? "Allow with \(viewModel.biometryName)" : "Allow access")
        }
    }

    private func comparisonCode(_ code: String) -> some View {
        VStack(spacing: 8) {
            Text("Match this code in your browser")
                .font(.subheadline.weight(.medium)).multilineTextAlignment(.center)
            Text(verbatim: code)
                .font(.system(.largeTitle, design: .rounded, weight: .bold).monospacedDigit())
                .tracking(6).lineLimit(1).minimumScaleFactor(0.5)
                .environment(\.layoutDirection, .leftToRight)
                .accessibilityLabel(code.map { String($0) }.joined(separator: " "))
        }
        .foregroundStyle(.white)
        .padding(20)
        .frame(maxWidth: .infinity)
        .background {
            LinearGradient(colors: [PostkeyTheme.ink, PostkeyTheme.indigo],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            PostkeyWave().opacity(0.25)
        }
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .privacySensitive()
    }

    // Original owner-generated codes have no app consent, so keep the
    // fingerprint check and never imply that scanning one grants app access.
    private func ownerLink(_ qr: PairingQRPayload, expires: Int64) -> some View {
        AdaptiveColumns {
            PostkeyHeading("Link this iPhone", subtitle: "Check that the address and fingerprint exactly match the computer that showed this code.")
            PostkeyCard {
                Text("Address").font(.headline)
                Text(verbatim: qr.workerUrl).font(.subheadline.monospaced())
                Divider()
                Text("Fingerprint").font(.headline)
                Text(verbatim: qr.workerPubFingerprint).font(.subheadline.monospaced())
            }
        } detail: {
            Text("Linking this iPhone doesn’t give any app access.")
                .foregroundStyle(PostkeyTheme.textSecondary)
            actions(expires: expires, firstLink: true, title: "Details match, link iPhone")
        }
    }

    private func actions(expires: Int64, firstLink: Bool, title: String) -> some View {
        VStack(spacing: 12) {
            if let error = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn’t finish", message: error)
            }
            TimelineView(.periodic(from: .now, by: 1)) { time in
                if Int64(time.date.timeIntervalSince1970) >= expires {
                    PostkeyBanner(.warning, title: "Code expired", message: "Start again in your app to get a new code.")
                    scanAgain
                } else {
                    PostkeyPrimaryButton(title, icon: firstLink ? biometricIcon : "link", isLoading: viewModel.isBusy) {
                        Task { await viewModel.confirmCommitmentAndActivate() }
                    }
                    PostkeySecondaryButton(firstLink ? "Cancel" : "Deny access", foreground: PostkeyTheme.coral) {
                        if firstLink { dismiss() }
                        else {
                            Task { if await viewModel.denyLink() { dismiss() } }
                        }
                    }
                    if viewModel.errorMessage != nil { scanAgain }
                }
            }
        }.disabled(viewModel.isBusy)
    }

    private var biometricIcon: String {
        switch viewModel.biometryName {
        case "Touch ID": return "touchid"
        case "Face ID": return "faceid"
        default: return "lock"
        }
    }

    private var scanAgain: some View {
        PostkeySecondaryButton("Scan again", icon: "qrcode.viewfinder") {
            viewModel.cancelConfirmation()
            screenshot = nil
        }
    }

    private var result: some View {
        AdaptiveColumns {
            PostkeyArtwork(kind: viewModel.errorMessage == nil ? .pairing : .apps)
            if let app = viewModel.linkedApp {
                PostkeyHeading("Access allowed", subtitle: "Return to your browser to finish connecting \(appName(app)).")
            } else if let error = viewModel.errorMessage {
                PostkeyBanner(.warning, title: "Check app access", message: error)
            } else {
                PostkeyHeading("iPhone linked", subtitle: "You can now review app requests.")
            }
        } detail: {
            PostkeyCard {
                Text("App access").font(.headline)
                Text("In Apps, you can review permissions or disconnect an app at any time.")
                    .foregroundStyle(PostkeyTheme.textSecondary)
                PostkeyPrimaryButton("Go to Apps", icon: "arrow.right") {
                    dismiss()
                    tab.wrappedValue = .connectAI
                }
                scanAgain
            }
        }
    }
}

// Only examine the selected image on this device. A QR from a screenshot
// goes through the same verification and consent as a live scan.
enum ConnectionScreenshot {
    static func read(_ data: Data) -> String? {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        do {
            try VNImageRequestHandler(data: data, options: [:]).perform([request])
            guard let codes = request.results, codes.count == 1 else { return nil }
            return codes[0].payloadStringValue
        } catch {
            // Some devices and simulators can't create a Vision inference context.
            // Never retry a successful detection that returned multiple codes.
            return readWithCoreImage(data)
        }
    }

    private static func readWithCoreImage(_ data: Data) -> String? {
        guard let image = CIImage(data: data, options: [.applyOrientationProperty: true]),
              let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                        options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) else { return nil }
        let codes = detector.features(in: image)
        guard codes.count == 1, let code = codes.first as? CIQRCodeFeature else { return nil }
        return code.messageString
    }
}

// Four fixed corners keep the code unobstructed even in a narrow folded pane.
private struct ScannerCorners: Shape {
    func path(in rect: CGRect) -> Path {
        let size = min(rect.width, rect.height)
        let radius = min(18, size * 0.1)
        let length = min(42, size * 0.22)
        var path = Path()
        let signs: [CGFloat] = [-1, 1]
        for x in signs {
            for y in signs {
                let corner = CGPoint(x: rect.midX + x * size / 2, y: rect.midY + y * size / 2)
                let end = CGPoint(x: corner.x, y: corner.y - y * length)
                path.move(to: CGPoint(x: corner.x - x * length, y: corner.y))
                path.addArc(tangent1End: corner, tangent2End: end, radius: radius)
                path.addLine(to: end)
            }
        }
        return path
    }
}

// MARK: - AVFoundation Live QR Scanner Wrapper (Permission-Aware, Foldable-Resizing, Auto-Cleanup)

final class CameraPreviewContainerView: UIView {
    private var rotation: AVCaptureDevice.RotationCoordinator?
    private var rotationObservation: NSKeyValueObservation?

    func followRotation(of device: AVCaptureDevice, preview: AVCaptureVideoPreviewLayer) {
        let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: preview)
        rotation = coordinator
        rotationObservation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.initial, .new]) { [weak self] _, change in
            guard let angle = change.newValue else { return }
            Task { @MainActor in
                guard let connection = self?.previewLayer?.connection, connection.isVideoRotationAngleSupported(angle) else { return }
                connection.videoRotationAngle = angle
            }
        }
    }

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
        label.textColor = .white
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }()

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = UIColor(red: 0.055, green: 0.071, blue: 0.18, alpha: 1.0)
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
        view.statusLabel.text = "Camera unavailable in Simulator.\nChoose a screenshot below."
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
                            view.statusLabel.text = "Camera permission is off.\nEnable Camera in Settings or choose a screenshot."
                        }
                    }
                }
            case .denied, .restricted:
                view.statusLabel.text = "Camera permission is off.\nEnable Camera in Settings or choose a screenshot."
            @unknown default:
                view.statusLabel.text = "Camera unavailable. Choose a screenshot."
            }
        }

        @MainActor
        private func configureAndStartSession(in view: CameraPreviewContainerView) {
            guard !isConfigured, !isDismantled else { return }
            let session = AVCaptureSession()
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input) else {
                view.statusLabel.text = "Camera unavailable. Choose a screenshot."
                return
            }
            session.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                view.statusLabel.text = "Camera unavailable. Choose a screenshot."
                return
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            view.previewLayer = preview
            view.followRotation(of: device, preview: preview)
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
            guard !isDismantled, isScanningEnabled,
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
