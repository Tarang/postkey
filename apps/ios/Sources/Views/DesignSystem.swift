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

    // Fixed colors are reserved for illustration and camera surfaces.
    public static let ink = Color(red: 0.10, green: 0.09, blue: 0.08)
    public static let flame = Color(red: 1, green: 0.33, blue: 0.08)
    public static let canvas = adaptive(0xF8F7F3, 0x10100F)
    public static let surface = adaptive(0xFFFFFF, 0x1E1E1B)
    public static let surfaceElevated = adaptive(0xEEEDE8, 0x2B2B28)
    public static let border = adaptive(0xDFDFD9, 0x393935)
    public static let accent = adaptive(0xB33909, 0xFF9A62)
    public static let cyan = adaptive(0x17627F, 0x94D5FF)
    public static let emerald = adaptive(0x006C47, 0x72E9BD)
    public static let amber = adaptive(0x824408, 0xFFCD88)
    public static let coral = adaptive(0xB51E3C, 0xFF929F)
    public static let textPrimary = adaptive(0x191917, 0xFAF9F4)
    public static let textSecondary = adaptive(0x5F5E59, 0xBBBCB4)
    public static let textMuted = adaptive(0x686862, 0xADADA4)
    static let onAccent = adaptive(0xFFFFFF, 0x171713)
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
        let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
        VStack(alignment: .leading, spacing: 14) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background {
            shape.fill(background)
                .shadow(color: PostkeyTheme.ink.opacity(0.025), radius: 6, y: 3)
        }
        .overlay(shape.strokeBorder(contrast == .increased ? PostkeyTheme.textMuted : borderColor.opacity(0.54), lineWidth: 0.65))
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
        tint: Color = PostkeyTheme.textPrimary,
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
                    .font(.system(.headline, design: .default, weight: .semibold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .foregroundStyle(PostkeyTheme.onAccent)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16).padding(.vertical, 14)
            .frame(minHeight: 56)
            .background(tint, in: Capsule())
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
                    .font(.system(.callout, design: .default, weight: .semibold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .foregroundStyle(foreground)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 12).padding(.vertical, 12)
            .frame(minHeight: 50)
            .background(PostkeyTheme.surfaceElevated, in: Capsule())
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
            .font(.system(.caption, design: .default, weight: .semibold))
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
        HStack(spacing: 5) {
            PostkeyMark()
                .foregroundStyle(PostkeyTheme.flame)
                .frame(width: 27, height: 27)
                .accessibilityHidden(true)
            Text("Postkey").font(.title2.weight(.bold)).tracking(-0.9)
                .foregroundStyle(PostkeyTheme.textPrimary)
        }
        .accessibilityAddTraits(.isHeader)
    }
}

/// Widths are local to the navigation destination, after the system tab
/// strip and safe areas. A physical division takes precedence over centering.
struct PostkeyPanes {
    let horizontal: Bool
    let stacked: Bool
    let gap: CGFloat
    let primaryWidth: CGFloat
    let detailWidth: CGFloat
    let primaryHeight: CGFloat?
    let detailHeight: CGFloat?
    var divided: Bool { horizontal || stacked }

    init(size: CGSize, division: CGRect?, regular: Bool, accessibility: Bool) {
        let w = max(0, size.width)
        let h = max(0, size.height)
        let local = division?.intersection(CGRect(origin: .zero, size: size))
        let hinge = local.flatMap { $0.isNull ? nil : $0 }
        stacked = hinge.map { $0.width > $0.height } ?? false
        horizontal = !stacked && (hinge != nil || (regular && w >= 620 && !accessibility))
        let edge: CGFloat = w < 360 ? 14 : horizontal && w >= 755 ? 26 : 20
        if horizontal {
            let margin = max(edge, (w - 1100) / 2)
            let center = hinge?.midX ?? w / 2
            gap = (hinge?.width ?? 0) + (w >= 755 ? 44 : 28)
            primaryWidth = max(0, center - margin - gap / 2)
            detailWidth = max(0, w - center - margin - gap / 2)
            primaryHeight = h
            detailHeight = h
        } else {
            primaryWidth = min(540, max(0, w - 2 * edge))
            detailWidth = primaryWidth
            if let hinge, stacked {
                gap = hinge.height + 20
                primaryHeight = max(0, hinge.minY - 10)
                detailHeight = max(0, h - hinge.maxY - 10)
            } else {
                gap = 18
                primaryHeight = nil
                detailHeight = nil
            }
        }
    }
}

extension EnvironmentValues {
    @Entry var postkeyWide = false
}

struct AdaptiveColumns<Primary: View, Detail: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.horizontalSizeClass) private var widthClass
    @ViewBuilder var primary: () -> Primary
    @ViewBuilder var detail: () -> Detail

    var body: some View {
        GeometryReader { proxy in
            let panes = PostkeyPanes(size: proxy.size, division: proxy.postkeyDivision,
                                     regular: widthClass == .regular, accessibility: typeSize.isAccessibilitySize)
            let layout = panes.horizontal
                ? AnyLayout(HStackLayout(alignment: .top, spacing: panes.gap))
                : AnyLayout(VStackLayout(alignment: .center, spacing: panes.gap))
            // Keep the same views mounted across a resize so an in-progress
            // review, address comparison or balance read doesn't disappear.
            ScrollView {
                layout {
                    WalletPane(height: panes.primaryHeight, wide: panes.horizontal, content: primary)
                        .frame(width: panes.primaryWidth)
                    WalletPane(height: panes.detailHeight, wide: panes.horizontal, content: detail)
                        .frame(width: panes.detailWidth)
                }
                .environment(\.postkeyWide, panes.horizontal)
                .environment(\.compactArtwork, !panes.horizontal && proxy.size.height < 725)
                .padding(.top, panes.divided ? 0 : 14)
                .padding(.bottom, panes.divided ? 0 : 32)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
            .foregroundStyle(PostkeyTheme.textPrimary)
        }
        .background(PostkeyTheme.canvas.ignoresSafeArea())
    }

}

private struct WalletPane<Content: View>: View {
    let height: CGFloat?
    let wide: Bool
    @ViewBuilder var content: () -> Content
    @State private var naturalHeight: CGFloat = 1

    var body: some View {
        // On the cover, fit each pane to all its contents. The surrounding
        // page owns scrolling. The open display gives each pane a viewport.
        ScrollView {
            VStack(alignment: .leading, spacing: wide ? 20 : 18, content: content)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, wide ? 22 : height == nil ? 0 : 8)
                .padding(.bottom, wide ? 26 : height == nil ? 0 : 8)
                .onGeometryChange(for: CGFloat.self) { ceil($0.size.height) } action: { naturalHeight = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: height ?? naturalHeight)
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

// Keep the object independent of the background in both appearances.
struct PostkeyHero: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var appeared = false

    var body: some View {
        Image("PostkeySculpture")
            .resizable()
            .scaledToFit()
            .padding(5)
            .shadow(color: PostkeyTheme.flame.opacity(0.12), radius: 14, y: 11)
            .scaleEffect(appeared || reduceMotion ? 1 : 0.93)
            .rotationEffect(.degrees(appeared || reduceMotion ? 0 : -5))
            .onAppear {
                withAnimation(reduceMotion ? nil : .spring(duration: 0.7, bounce: 0.21)) {
                    appeared = true
                }
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}
