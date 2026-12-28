import AVFoundation
import SwiftUI
import PhotosUI
import CoreImage
import Vision

public struct PairingScannerView: View {
    // Keep the verified request mounted across rotations and folds.
    @State private var viewModel: PairingViewModel
    @State private var screenshot: PhotosPickerItem?
    @State private var confirmCancel = false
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
        .navigationTitle(navigationTitle)
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(viewModel.isBusy || firstAppLink)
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
        .confirmationDialog("Cancel this connection?", isPresented: $confirmCancel, titleVisibility: .visible) {
            Button("Cancel connection", role: .destructive) {
                viewModel.cancelConfirmation()
                dismiss()
            }
            Button("Keep reviewing", role: .cancel) {}
        } message: {
            Text("This iPhone won’t be linked. To try again, start a new connection in your app to get a fresh code.")
        }
    }

    private var firstAppLink: Bool {
        if case .awaitingCommitmentConfirmation(_, let challenge, _) = viewModel.step {
            return challenge.consent != nil
        }
        return false
    }

    private var navigationTitle: String {
        switch viewModel.step {
        case .scanQR: "Connect an app"
        case .awaitingCommitmentConfirmation(_, let challenge, _):
            challenge.consent == nil ? "Link iPhone" : "Review access"
        case .reviewLink: "Review access"
        case .paired: "Postkey"
        }
    }

    private var scanner: some View {
        AdaptiveColumns {
            PostkeyHeading("Scan QR code", subtitle: "Frame the code on the Postkey page in your browser.")
            camera
            if let error = viewModel.errorMessage {
                PostkeyBanner(.error, title: "Couldn’t read this request", message: error)
                scanAgain
            } else if viewModel.isBusy || screenshot != nil {
                ProgressView("Checking request…").frame(maxWidth: .infinity)
            }
        } detail: {
            VStack(alignment: .leading, spacing: 14) {
                Text("On this iPhone?").font(.title3.weight(.semibold)).tracking(-0.4)
                    .accessibilityAddTraits(.isHeader)
                Text("Take a screenshot of the QR code and choose it here. Keep it private.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
                PhotosPicker(selection: $screenshot, matching: .images) {
                    Label("Choose a screenshot", systemImage: "photo.on.rectangle")
                        .font(.headline).foregroundStyle(PostkeyTheme.textPrimary)
                        .multilineTextAlignment(.center).padding(.horizontal, 16).padding(.vertical, 14)
                        .frame(maxWidth: .infinity, minHeight: 52)
                        .background(PostkeyTheme.surface, in: Capsule())
                        .overlay(Capsule().strokeBorder(PostkeyTheme.border, lineWidth: 0.8))
                }
                .buttonStyle(PostkeyPressStyle())
                .accessibilityHint("Postkey reads the code on this device.")
            }
            .disabled(viewModel.isBusy || screenshot != nil)
            PostkeyCard(padding: 16) {
                if let address = viewModel.walletAddress {
                    AppWalletAddress(address: address)
                }
                Label("You’ll review access before connecting.", systemImage: "hand.raised")
                    .font(.footnote).foregroundStyle(PostkeyTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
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
                        Task {
                            guard visible, phase == .active, screenshot == nil, viewModel.errorMessage == nil else { return }
                            await viewModel.handleScannedQRString(value)
                        }
                    }
                }
                ScannerCorners()
                    .stroke(PostkeyTheme.flame, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .shadow(color: PostkeyTheme.ink.opacity(0.55), radius: 2)
                    .padding(20).allowsHitTesting(false).accessibilityHidden(true)
            }
            .frame(maxWidth: .infinity)
            .frame(height: 288)
            .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
            .accessibilityElement(children: .combine)
            .accessibilityLabel("QR scanner")
            .privacySensitive()
        }
    }

    private func review(_ request: PendingOAuthConsentDTO, firstLink: Bool, expires: Int64) -> some View {
        AdaptiveColumns {
            AppAccessIdentity(request: request, walletAddress: viewModel.walletAddress)
        } detail: {
            AppPermissionList(scopes: request.scopes)
            actions(expires: expires, firstLink: firstLink,
                    title: firstLink ? "Allow with \(viewModel.biometryName)" : "Allow access")
        }
    }

    // Original owner-generated codes have no app consent, so keep the
    // fingerprint check and never imply that scanning one grants app access.
    private func ownerLink(_ qr: PairingQRPayload, expires: Int64) -> some View {
        AdaptiveColumns {
            PostkeyHeading("Link this iPhone", subtitle: "Check that the address and fingerprint match the original setup details.")
            PostkeyCard {
                Text("Service address").font(.headline)
                Text(verbatim: qr.workerUrl).font(.subheadline.monospaced())
                Divider()
                Text("Fingerprint").font(.headline)
                Text(verbatim: qr.workerPubFingerprint).font(.subheadline.monospaced())
            }
        } detail: {
            if let address = viewModel.walletAddress {
                AppWalletAddress(address: address)
            }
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
                    RequestExpiryLabel(expires: expires, now: time.date)
                    PostkeyPrimaryButton(title, icon: firstLink ? biometricIcon : "link", isLoading: viewModel.isBusy) {
                        Task { await viewModel.confirmCommitmentAndActivate() }
                    }
                    PostkeySecondaryButton(firstLink ? "Cancel" : "Deny access", foreground: PostkeyTheme.coral) {
                        if firstAppLink { confirmCancel = true }
                        else if firstLink { dismiss() }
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
            PostkeyHero()
                .frame(maxWidth: .infinity)
                .frame(height: 196)
                .overlay(alignment: .bottom) {
                    Image(systemName: viewModel.errorMessage == nil ? "checkmark" : "exclamationmark")
                        .font(.system(size: 21, weight: .bold))
                        .foregroundStyle(PostkeyTheme.canvas)
                        .frame(width: 48, height: 48)
                        .background(PostkeyTheme.textPrimary, in: Circle())
                        .overlay(Circle().strokeBorder(PostkeyTheme.canvas, lineWidth: 3))
                }
                .accessibilityHidden(true)
            if let app = viewModel.linkedApp {
                PostkeyHeading("Access allowed", subtitle: "Return to the original browser tab to finish connecting \(app.appDisplayName). If it’s still waiting, select Check now.")
            } else if let error = viewModel.errorMessage {
                PostkeyBanner(.warning, title: "Check app access", message: error)
            } else {
                PostkeyHeading("iPhone linked", subtitle: "You can now review app requests.")
            }
        } detail: {
            VStack(alignment: .leading, spacing: 14) {
                PostkeyCard(padding: 16) {
                    if let address = viewModel.walletAddress {
                        AppWalletAddress(address: address)
                    }
                    Text("In Apps, you can check permissions or disconnect an app at any time.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
                }
                PostkeyPrimaryButton("Go to Apps", icon: "arrow.right") {
                    dismiss()
                    tab.wrappedValue = .connectAI
                }
                scanAgain
            }
        }
    }
}

struct RequestExpiryLabel: View {
    let expires: Int64
    let now: Date

    var body: some View {
        let seconds = max(0, expires - Int64(now.timeIntervalSince1970))
        let remaining = String(format: "%lld:%02lld", seconds / 60, seconds % 60)
        Label("Expires in \(remaining)", systemImage: "clock")
            .monospacedDigit().font(.footnote.weight(.medium))
            .foregroundStyle(seconds < 60 ? PostkeyTheme.amber : PostkeyTheme.textSecondary)
            .accessibilityLabel("Expires \(Date(timeIntervalSince1970: TimeInterval(expires)), style: .time)")
    }
}

struct AppWalletAddress: View {
    let address: String
    @Environment(\.ledgerProfile) private var profile
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        DisclosureGroup {
            MiddleHighlightAddressView(address: address, emphasizeMiddle: false).padding(.top, 6)
        } label: {
            HStack(spacing: 12) {
                if !typeSize.isAccessibilitySize {
                    Image(systemName: "wallet.pass.fill")
                        .font(.body.weight(.medium)).foregroundStyle(PostkeyTheme.accent)
                        .frame(width: 38, height: 38)
                        .background(PostkeyTheme.accent.opacity(0.1), in: Circle())
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: profile?.activeName ?? "Postkey wallet")
                        .font(.headline).foregroundStyle(PostkeyTheme.textPrimary)
                    Text(verbatim: PostkeyAddressPill(address).compactAddress)
                        .font(.subheadline.monospaced()).foregroundStyle(PostkeyTheme.textSecondary)
                        .environment(\.layoutDirection, .leftToRight)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle())
        }
        .accessibilityHint("Show or hide the full wallet address.")
        .privacySensitive()
    }
}

private extension PendingOAuthConsentDTO {
    var appDisplayName: String {
        isGrokBot ? "Grok Bot" : AntiPoisoningAnalyzer.sanitizeUntrustedText(clientName, maxLength: 512)
    }
}

// Present the same identity and exact return host whether opened from the QR or Apps.
struct AppAccessIdentity: View {
    let request: PendingOAuthConsentDTO
    var walletAddress: String?

    private func safe(_ text: String) -> String {
        AntiPoisoningAnalyzer.sanitizeUntrustedText(text, maxLength: 512)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text(verbatim: request.appDisplayName)
                    .font(.largeTitle.bold()).tracking(-0.9)
                    .accessibilityAddTraits(.isHeader)
                if request.isGrokBot {
                    Text("Registered as \(safe(request.clientName))")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            if let code = request.verificationCode, !code.isEmpty {
                verificationSlip(safe(code))
            }
            if let walletAddress {
                AppWalletAddress(address: walletAddress)
            }
            VStack(alignment: .leading, spacing: 7) {
                Text("Returns to").font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                Text(verbatim: safe(request.redirectHost))
                    .font(.body.monospaced().weight(.semibold))
                    .environment(\.layoutDirection, .leftToRight)
                Text("Continue only if you started this request and the details match your browser.")
                    .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func verificationSlip(_ code: String) -> some View {
        let sixDigits = code.utf8.count == 6 && code.utf8.allSatisfy { (48...57).contains($0) }
        return VStack(spacing: 9) {
            Text("Match this code in your browser")
                .font(.subheadline.weight(.medium)).multilineTextAlignment(.center)
                .foregroundStyle(PostkeyTheme.textSecondary)
            if sixDigits {
                Text(verbatim: "\(code.prefix(3)) \(code.suffix(3))")
                    .font(.largeTitle.weight(.semibold).monospacedDigit())
                    .tracking(4).lineLimit(1).minimumScaleFactor(0.5)
                    .environment(\.layoutDirection, .leftToRight)
                    .accessibilityLabel(code.map { String($0) }.joined(separator: " "))
            } else {
                Text(verbatim: code).font(.title3.monospaced().weight(.semibold))
                    .multilineTextAlignment(.center).environment(\.layoutDirection, .leftToRight)
            }
        }
        .padding(.vertical, 18).padding(.horizontal, 20)
        .frame(maxWidth: .infinity)
        .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(alignment: .leading) { notch }
        .overlay(alignment: .trailing) { notch }
        .privacySensitive()
    }

    private var notch: some View {
        Circle().fill(PostkeyTheme.canvas).frame(width: 20, height: 20)
            .frame(width: 0).allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct AppPermissionList: View {
    let scopes: [String]
    var reviewing = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(reviewing ? "Requested access" : "Allowed actions")
                .font(.headline).accessibilityAddTraits(.isHeader)
            ForEach(scopes.indices, id: \.self) { index in
                permission(scopes[index])
            }
            if reviewing {
                Divider()
                Label("You approve every payment.", systemImage: "lock.fill")
                    .font(.subheadline.weight(.medium)).foregroundStyle(PostkeyTheme.accent)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func permission(_ value: String) -> some View {
        let scope = AllowedAgentScope(rawValue: value)
        let symbol: String = switch scope {
        case .portfolioRead: "wallet.bifold"
        case .inspectRead: "shield"
        case .quoteCreate: "arrow.left.arrow.right"
        case .approvalRequest: "paperplane"
        case .approvalRead: "clock"
        case .approvalCancel: "xmark.circle"
        case nil: "exclamationmark.octagon"
        }
        return Label {
            Text(verbatim: scope?.humanDescription ?? AntiPoisoningAnalyzer.sanitizeUntrustedText(value, maxLength: 255))
        } icon: {
            Image(systemName: symbol).foregroundStyle(scope == nil ? PostkeyTheme.coral : PostkeyTheme.textSecondary)
        }
        .font(.subheadline)
        .foregroundStyle(scope == nil ? PostkeyTheme.coral : PostkeyTheme.textPrimary)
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
        backgroundColor = UIColor(PostkeyTheme.ink)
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
