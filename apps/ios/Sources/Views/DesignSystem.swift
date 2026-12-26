import SwiftUI
import UIKit
import UniformTypeIdentifiers

public enum PostkeyTheme {
    private static func adaptive(_ day: UInt32, _ night: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let rgb = traits.userInterfaceStyle == .dark ? night : day
            return UIColor(red: CGFloat(rgb >> 16) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        })
    }

    // Fixed pigments for illustrations and pass surfaces in either appearance.
    public static let ink = Color(red: 0.055, green: 0.071, blue: 0.18)
    public static let indigo = Color(red: 80 / 255, green: 70 / 255, blue: 229 / 255)
    public static let periwinkle = Color(red: 180 / 255, green: 189 / 255, blue: 1)

    public static let canvas = adaptive(0xF4F5FB, 0x08090F)
    public static let surface = adaptive(0xFFFFFF, 0x161720)
    public static let surfaceElevated = adaptive(0xEDEFF8, 0x242637)
    public static let border = adaptive(0xDDE0EE, 0x313345)
    public static let accent = adaptive(0x5046E5, 0xB4BDFF)
    public static let cyan = adaptive(0x006481, 0x83E5FF)
    public static let emerald = adaptive(0x006E56, 0x6EE7C6)
    public static let amber = adaptive(0x8A4A00, 0xFFCA7B)
    public static let coral = adaptive(0xBB2544, 0xFF91A3)
    public static let textPrimary = adaptive(0x10132A, 0xF7F8FF)
    public static let textSecondary = adaptive(0x4E546B, 0xB5B9D0)
    public static let textMuted = adaptive(0x606780, 0x9DA2BC)
    static let onAccent = adaptive(0xFFFFFF, 0x0E122E)
}

// MARK: - Sensitive Local-Only Expiring Pasteboard Helper

public enum SensitivePasteboard {
    /// Copies sensitive text (API keys, backup files, receipts) strictly local-only (NO Universal Clipboard sync)
    /// and automatically expires it after `ttlSeconds` (default 120s).
    public static func copy(_ value: String, ttlSeconds: TimeInterval = 120) {
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(ttlSeconds)]
        )
    }
}

// MARK: - Bounded Backup File Reader (Prevents OOM From Oversized File Imports)

public enum SafeBackupFileReader {
    public static let maxBackupBytes: Int = 262_144 // 256 KB hard cap

    public enum ReadError: Error, LocalizedError, Sendable {
        case fileTooLarge(maxBytes: Int)
        case invalidUtf8

        public var errorDescription: String? {
            switch self {
            case .fileTooLarge(let maxBytes):
                return "Backup file is too large (max \(maxBytes / 1024) KB). Choose a valid Postkey backup file."
            case .invalidUtf8:
                return "Backup file is not valid UTF-8 text."
            }
        }
    }

    /// Reads at most `maxBytes` from a security-scoped file URL using a bounded `FileHandle` read
    /// so oversized files can NEVER trigger an iOS Jetsam OOM kill.
    public static func readUtf8File(url: URL, maxBytes: Int = maxBackupBytes) throws -> String {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
        guard data.count <= maxBytes else {
            throw ReadError.fileTooLarge(maxBytes: maxBytes)
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw ReadError.invalidUtf8
        }
        return text
    }
}

// MARK: - Native Backup File Exporter Document (`Postkey-Backup.postkey`)

public struct PostkeyBackupDocument: FileDocument {
    public static var readableContentTypes: [UTType] { [.data, .json, .plainText] }
    public var content: String

    public init(content: String = "") {
        self.content = content
    }

    public init(configuration: ReadConfiguration) throws {
        if let data = configuration.file.regularFileContents,
           let str = String(data: data, encoding: .utf8) {
            self.content = str
        } else {
            self.content = ""
        }
    }

    public func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(content.utf8))
    }
}

// MARK: - Single column forms

public struct AdaptivePageContainer<Content: View, Footer: View>: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    private let spacing: CGFloat
    private let content: () -> Content
    private let footer: () -> Footer

    public init(
        spacing: CGFloat = 18,
        @ViewBuilder content: @escaping () -> Content,
        @ViewBuilder footer: @escaping () -> Footer
    ) {
        self.spacing = spacing
        self.content = content
        self.footer = footer
    }

    public var body: some View {
        ZStack {
            PostkeyTheme.canvas.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: spacing) {
                    content()
                }
                .frame(maxWidth: 500, alignment: .leading)
                .padding(.horizontal, horizontalSizeClass == .regular ? 28 : 18)
                .padding(.top, 12)
                .padding(.bottom, 28)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            footer()
        }
    }
}

public extension AdaptivePageContainer where Footer == EmptyView {
    init(
        spacing: CGFloat = 18,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(spacing: spacing, content: content, footer: { EmptyView() })
    }
}

public struct StickyActionBar<Content: View>: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    private let content: () -> Content

    public init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
    }

    public var body: some View {
        VStack(spacing: 10) {
            content()
        }
        .frame(maxWidth: 500)
        .padding(.horizontal, horizontalSizeClass == .regular ? 28 : 18)
        .padding(.top, 12)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity)
        .background(.regularMaterial)
        .overlay(alignment: .top) { Divider() }
    }
}

// MARK: - Cards, Inputs, Badges & Buttons

public struct PostkeyCard<Content: View>: View {
    @Environment(\.colorSchemeContrast) private var contrast
    private let background: Color
    private let borderColor: Color
    private let padding: CGFloat
    private let content: () -> Content

    public init(
        background: Color = PostkeyTheme.surface,
        borderColor: Color = PostkeyTheme.border,
        padding: CGFloat = 20,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.background = background
        self.borderColor = borderColor
        self.padding = padding
        self.content = content
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 26, style: .continuous)
        VStack(alignment: .leading, spacing: 14) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background {
            shape.fill(background)
                .shadow(color: PostkeyTheme.ink.opacity(0.046), radius: 11, y: 5)
        }
        .overlay(shape.strokeBorder(contrast == .increased ? PostkeyTheme.textMuted : borderColor, lineWidth: 0.6))
    }
}

public struct PostkeyPrimaryButton: View {
    private let title: String
    private let icon: String?
    private let tint: Color
    private let isLoading: Bool
    private let action: () -> Void

    public init(
        _ title: String,
        icon: String? = nil,
        tint: Color = PostkeyTheme.accent,
        isLoading: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.icon = icon
        self.tint = tint
        self.isLoading = isLoading
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                if isLoading {
                    ProgressView().tint(PostkeyTheme.onAccent)
                } else if let icon {
                    Image(systemName: icon)
                        .font(.body.weight(.semibold))
                        .accessibilityHidden(true)
                }
                Text(title)
                    .font(.system(.headline, design: .rounded, weight: .semibold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .foregroundStyle(PostkeyTheme.onAccent)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16).padding(.vertical, 14)
            .frame(minHeight: 56)
            .background {
                RoundedRectangle(cornerRadius: 19, style: .continuous)
                    .fill(tint)
                    .overlay {
                        RoundedRectangle(cornerRadius: 19, style: .continuous)
                            .strokeBorder(LinearGradient(colors: [.white.opacity(0.28), .clear],
                                                         startPoint: .top, endPoint: .bottom), lineWidth: 1)
                    }
                    .shadow(color: tint.opacity(0.18), radius: 8, y: 4)
            }
        }
        .buttonStyle(PostkeyPressStyle())
        .disabled(isLoading)
    }
}

public struct PostkeySecondaryButton: View {
    private let title: String
    private let icon: String?
    private let foreground: Color
    private let action: () -> Void

    public init(
        _ title: String,
        icon: String? = nil,
        foreground: Color = PostkeyTheme.textPrimary,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.icon = icon
        self.foreground = foreground
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if let icon {
                    Image(systemName: icon)
                        .font(.subheadline.weight(.medium))
                        .accessibilityHidden(true)
                }
                Text(title)
                    .font(.system(.callout, design: .rounded, weight: .semibold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .foregroundStyle(foreground)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 12).padding(.vertical, 12)
            .frame(minHeight: 50)
            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 17, style: .continuous))
        }
        .buttonStyle(PostkeyPressStyle())
    }
}

public struct PostkeyInputBox<Content: View>: View {
    private let label: String?
    private let content: () -> Content

    public init(_ label: String? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.label = label
        self.content = content
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let label {
                Text(label)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            content()
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
    }
}

public struct PostkeyBanner: View {
    public enum Style {
        case success, warning, error, info

        var color: Color {
            switch self {
            case .success: return PostkeyTheme.emerald
            case .warning: return PostkeyTheme.amber
            case .error: return PostkeyTheme.coral
            case .info: return PostkeyTheme.cyan
            }
        }

        var icon: String {
            switch self {
            case .success: return "checkmark.circle.fill"
            case .warning: return "exclamationmark.triangle.fill"
            case .error: return "xmark.octagon.fill"
            case .info: return "info.circle.fill"
            }
        }
    }

    private let style: Style
    private let title: String
    private let message: String?

    public init(_ style: Style, title: String, message: String? = nil) {
        self.style = style
        self.title = title
        self.message = message
    }

    public var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: style.icon)
                .foregroundStyle(style.color)
                .font(.callout)
                .padding(.top, 2)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                if let message, !message.isEmpty {
                    Text(message)
                        .font(.subheadline)
                        .foregroundStyle(PostkeyTheme.textPrimary)
                        .lineSpacing(1.5)
                }
            }
            Spacer(minLength: 0)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(style.color.opacity(0.09), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

public struct PostkeyAddressPill: View {
    public let address: String

    public init(_ address: String) {
        self.address = address
    }

    public var compactAddress: String {
        guard address.count > 14 else { return address }
        return "\(address.prefix(8))…\(address.suffix(6))"
    }

    public var body: some View {
        Text(compactAddress)
            .font(.system(.caption, design: .monospaced).weight(.medium))
            .foregroundStyle(PostkeyTheme.textSecondary)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(PostkeyTheme.surfaceElevated, in: Capsule())
            .accessibilityLabel(address)
    }
}

public struct PostkeyStatusBadge: View {
    private let text: String
    private let color: Color

    public init(_ text: String, color: Color) {
        self.text = text
        self.color = color
    }

    public var body: some View {
        Text(text)
            .font(.system(.caption, design: .rounded, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(color.opacity(0.09), in: Capsule())
    }
}

struct PostkeyPressStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(enabled ? (configuration.isPressed ? 0.78 : 1) : 0.45)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.975 : 1)
            .animation(reduceMotion ? nil : .snappy(duration: 0.18), value: configuration.isPressed)
    }
}

struct PostkeyIcon: View {
    let symbol: String
    let color: Color

    init(_ symbol: String, color: Color = PostkeyTheme.accent) {
        self.symbol = symbol
        self.color = color
    }

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 18, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: 40, height: 40)
            .background(color.opacity(0.10), in: Circle())
            .accessibilityHidden(true)
    }
}

struct PostkeyHeading: View {
    let title: String
    let subtitle: String?

    init(_ title: String, subtitle: String? = nil) {
        self.title = title
        self.subtitle = subtitle
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.system(.title, design: .default, weight: .bold)).tracking(-0.55)
                .foregroundStyle(PostkeyTheme.textPrimary)
                .accessibilityAddTraits(.isHeader)
            if let subtitle {
                Text(subtitle).font(.body).foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(3)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct PostkeyWordmark: View {
    var body: some View {
        HStack(spacing: 10) {
            PostkeyMark()
                .foregroundStyle(.white)
                .padding(6)
                .frame(width: 37, height: 37)
                .background(PostkeyTheme.indigo.gradient, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                .accessibilityHidden(true)
            Text("Postkey").font(.system(.title2, design: .rounded, weight: .bold)).tracking(-0.6)
                .foregroundStyle(PostkeyTheme.textPrimary)
        }
        .accessibilityAddTraits(.isHeader)
    }
}

// Keep both panes mounted through width changes. A horizontal fold needs separate
// scroll areas so the top and bottom never put controls across the division.
struct AdaptiveColumns<Primary: View, Detail: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    @ViewBuilder var primary: () -> Primary
    @ViewBuilder var detail: () -> Detail

    var body: some View {
        GeometryReader { proxy in
            let split = proxy.postkeyDivision
            let stacked = split.map { $0.width > $0.height } ?? false
            let horizontal = !stacked && (split != nil || (proxy.size.width >= 600 && !typeSize.isAccessibilitySize))
            let spacing: CGFloat = horizontal ? max(20, (split?.width ?? 0) + 24) : (stacked ? (split?.height ?? 0) + 18 : 18)
            let layout = horizontal
                ? AnyLayout(HStackLayout(alignment: .top, spacing: spacing))
                : AnyLayout(VStackLayout(alignment: .leading, spacing: spacing))
            let inset: CGFloat = proxy.size.width < 360 ? 14 : 20
            let width = min(1080, proxy.size.width - 2 * inset)
            let pane = horizontal ? max(0, (width - spacing) / 2) : min(540, max(0, width))
            // A side tab bar or camera can leave a different amount of space
            // on each side. Use the division in local coordinates, not screen center.
            let offset = horizontal ? (split?.midX ?? proxy.size.width / 2) - proxy.size.width / 2 : 0

            ScrollView {
                layout {
                    column(height: stacked ? (split?.minY ?? 0) - 9 : nil) { primary() }
                        .frame(width: max(0, pane + offset))
                    column(height: stacked ? proxy.size.height - (split?.maxY ?? 0) - 9 : nil) { detail() }
                        .frame(width: max(0, pane - offset))
                }
                .environment(\.compactArtwork, !horizontal && proxy.size.height < 725)
                .padding(.top, stacked ? 0 : 14)
                .padding(.bottom, stacked ? 0 : 32)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
            .foregroundStyle(PostkeyTheme.textPrimary)
        }
        .background(PostkeyTheme.canvas.ignoresSafeArea())
    }

    @ViewBuilder private func column<V: View>(height: CGFloat?, @ViewBuilder content: () -> V) -> some View {
        let body = VStack(alignment: .leading, spacing: 18, content: content)
            .frame(maxWidth: .infinity, alignment: .leading)
        if let height {
            ScrollView { body.padding(.vertical, 8) }.frame(height: max(0, height))
        } else {
            body
        }
    }

}

extension GeometryProxy {
    var postkeyDivision: CGRect? {
        #if compiler(>=6.4)
        if #available(iOS 27.1, *) {
            return reservedRegions(kind: .division).first?.frame
        }
        #endif
        return nil
    }
}

// Scalable artwork drawn locally. No image downloads, codes or account data.
extension EnvironmentValues {
    @Entry var compactArtwork = false
}

// A P drawn in one continuous stroke, with an open channel under the counter.
struct PostkeyMark: Shape {
    func path(in rect: CGRect) -> Path {
        let unit = min(rect.width, rect.height) / 32
        var mark = Path()
        mark.move(to: CGPoint(x: 5, y: 30))
        mark.addLine(to: CGPoint(x: 5, y: 14))
        mark.addCurve(to: CGPoint(x: 16.5, y: 2),
                      control1: CGPoint(x: 5, y: 7), control2: CGPoint(x: 9.5, y: 2))
        mark.addCurve(to: CGPoint(x: 28, y: 13.5),
                      control1: CGPoint(x: 23.2, y: 2), control2: CGPoint(x: 28, y: 7))
        mark.addCurve(to: CGPoint(x: 16.5, y: 25),
                      control1: CGPoint(x: 28, y: 20), control2: CGPoint(x: 23.2, y: 25))
        mark.addLine(to: CGPoint(x: 14, y: 25))
        mark.addLine(to: CGPoint(x: 14, y: 18.8))
        mark.addLine(to: CGPoint(x: 16.5, y: 18.8))
        mark.addCurve(to: CGPoint(x: 21.5, y: 13.5),
                      control1: CGPoint(x: 19.6, y: 18.8), control2: CGPoint(x: 21.5, y: 16.4))
        mark.addCurve(to: CGPoint(x: 16.5, y: 8.3),
                      control1: CGPoint(x: 21.5, y: 10.6), control2: CGPoint(x: 19.4, y: 8.3))
        mark.addCurve(to: CGPoint(x: 11.5, y: 13.5),
                      control1: CGPoint(x: 13.6, y: 8.3), control2: CGPoint(x: 11.5, y: 10.3))
        mark.addLine(to: CGPoint(x: 11.5, y: 26))
        mark.closeSubpath()
        return mark.applying(CGAffineTransform(translationX: rect.midX - 16 * unit,
                                               y: rect.midY - 16 * unit).scaledBy(x: unit, y: unit))
    }
}

// A ribbon of hairlines that can be laid over a dark pass at any aspect ratio.
// All coordinates are relative to the container. No screen-size assumptions.
struct PostkeyWave: View {
    var body: some View {
        Canvas { context, size in
            let colors = Gradient(colors: [PostkeyTheme.periwinkle, .white,
                                           Color(red: 0.46, green: 0.95, blue: 1), PostkeyTheme.periwinkle])
            let shading = GraphicsContext.Shading.linearGradient(
                colors, startPoint: .zero, endPoint: CGPoint(x: size.width, y: size.height * 0.36)
            )
            let lines = min(48, max(18, Int(size.height / 5)))
            let weight = min(1.1, max(0.5, size.height / 265))
            func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: x * size.width, y: y * size.height)
            }
            for i in 0...lines {
                let t = CGFloat(i) / CGFloat(lines)
                var strand = Path()
                strand.move(to: point(-0.06, 0.19 + 0.76 * t))
                strand.addCurve(to: point(0.5, 0.56 + 0.19 * t),
                                control1: point(0.22, 1.03 - 0.82 * t),
                                control2: point(0.32, 0.2 + 0.79 * t))
                strand.addCurve(to: point(1.06, 0.8 - 0.85 * t),
                                control1: point(0.68, 0.92 - 0.41 * t),
                                control2: point(0.79, -0.27 + 1.13 * t))
                context.opacity = 0.25 + 0.55 * Double(t)
                context.stroke(strand, with: shading, lineWidth: weight)
            }
        }
        .clipped()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

struct PostkeyArtwork: View {
    @Environment(\.compactArtwork) private var compact
    enum Kind { case wallet, pairing, apps }
    let kind: Kind

    private let pearl = Color(red: 0.90, green: 0.93, blue: 1)
    private let ice = Color(red: 0.54, green: 0.95, blue: 1)

    var body: some View {
        ZStack {
            PostkeyTheme.ink
            RadialGradient(colors: [PostkeyTheme.indigo, .clear], center: .topTrailing,
                           startRadius: 0, endRadius: 300)
            PostkeyWave().opacity(0.58)
            Group {
                switch kind {
                case .wallet: wallet
                case .pairing: pairing
                case .apps: apps
                }
            }
            .shadow(color: PostkeyTheme.ink.opacity(0.25), radius: 10, y: 9)
            .scaleEffect(compact ? 0.72 : 1)
        }
        .frame(maxWidth: .infinity)
        .frame(height: compact ? 132 : 184)
        .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    private var wallet: some View {
        ZStack {
            pass(colors: [ice, .white, PostkeyTheme.periwinkle, ice])
                .rotationEffect(.degrees(12))
                .offset(x: 17, y: -13)
            pass(colors: [PostkeyTheme.periwinkle, PostkeyTheme.indigo, PostkeyTheme.ink])
                .overlay {
                    PostkeyWave().clipShape(RoundedRectangle(cornerRadius: 18))
                }
                .overlay(alignment: .topLeading) {
                    PostkeyMark().foregroundStyle(.white).frame(width: 28, height: 28).padding(12)
                }
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: "lock.fill").font(.system(size: 12, weight: .bold))
                        .foregroundStyle(ice).padding(14)
                }
                .rotationEffect(.degrees(-10))
                .offset(x: -15, y: 8)
        }
    }

    private func pass(colors: [Color]) -> some View {
        let outline = RoundedRectangle(cornerRadius: 18, style: .continuous)
        return outline.fill(LinearGradient(colors: colors, startPoint: .topLeading, endPoint: .bottomTrailing))
            .overlay(outline.strokeBorder(.white.opacity(0.55), lineWidth: 1))
            .frame(width: 164, height: 104)
            .shadow(color: PostkeyTheme.ink.opacity(0.4), radius: 8, y: 6)
    }

    private var pairing: some View {
        ZStack {
            ForEach(0..<3, id: \.self) { index in
                let diameter = CGFloat(102 + 25 * index)
                Circle().stroke(ice.opacity(0.6 - 0.15 * Double(index)), lineWidth: 0.8)
                    .frame(width: diameter, height: diameter)
            }
            tile("checkmark", size: 82, background: pearl, foreground: PostkeyTheme.indigo)
            Circle().fill(ice).frame(width: 9).offset(x: 45, y: -45)
            Circle().fill(.white).frame(width: 6).offset(x: -58, y: 49)
        }
    }

    private var apps: some View {
        ZStack {
            Ellipse().strokeBorder(ice.opacity(0.55), lineWidth: 1)
                .frame(width: 234, height: 82).rotationEffect(.degrees(-18))
            tile("bubble.left.fill", size: 56, background: PostkeyTheme.indigo, foreground: .white)
                .rotationEffect(.degrees(-12)).offset(x: -85, y: 16)
            tile("sparkles", size: 56, background: ice, foreground: PostkeyTheme.ink)
                .rotationEffect(.degrees(12)).offset(x: 88, y: -18)
            tile("link", size: 80, background: pearl, foreground: PostkeyTheme.indigo)
        }
    }

    private func tile(_ symbol: String, size: CGFloat, background: Color, foreground: Color) -> some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.31, style: .continuous)
        return Image(systemName: symbol)
            .font(.system(size: size * 0.46, weight: .semibold))
            .foregroundStyle(foreground)
            .frame(width: size, height: size)
            .background(background.gradient, in: shape)
            .overlay(shape.strokeBorder(.white.opacity(0.56), lineWidth: 1))
    }
}
