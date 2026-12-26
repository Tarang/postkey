import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - Modern Dark-First Theme (Phantom / Apple Wallet Inspired)

public enum PostkeyTheme {
    public static let canvas = Color(red: 0.043, green: 0.051, blue: 0.071)          // #0B0D12
    public static let surface = Color(red: 0.082, green: 0.094, blue: 0.129)         // #151821
    public static let surfaceElevated = Color(red: 0.110, green: 0.129, blue: 0.188) // #1C2130
    public static let border = Color(red: 0.141, green: 0.161, blue: 0.220)          // #242938
    public static let accent = Color(red: 0.388, green: 0.400, blue: 0.945)          // #6366F1 Indigo
    public static let cyan = Color(red: 0.220, green: 0.741, blue: 0.973)            // #38BDF8 Cyan
    public static let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)         // #10B981 Emerald
    public static let amber = Color(red: 0.961, green: 0.620, blue: 0.043)           // #F59E0B Amber
    public static let coral = Color(red: 0.937, green: 0.267, blue: 0.267)           // #EF4444 Coral
    public static let textPrimary = Color(red: 0.973, green: 0.980, blue: 0.988)     // #F8FAFC
    public static let textSecondary = Color(red: 0.580, green: 0.639, blue: 0.722)   // #94A3B8
    public static let textMuted = Color(red: 0.392, green: 0.455, blue: 0.545)       // #64748B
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

// MARK: - Foldable / iPhone Duo Adaptive Centered Page Container

/// Responsive scrollable container designed for BOTH narrow cover screens (iPhone / folded iPhone Duo)
/// and wide unfolded screens (unfolded iPhone Duo / iPad) — centering content at `maxWidth: 500`
/// with optional sticky bottom primary CTA bar via `safeAreaInset(edge: .bottom)`.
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
        VStack(spacing: 0) {
            Divider().overlay(PostkeyTheme.border)
            VStack(spacing: 10) {
                content()
            }
            .frame(maxWidth: 500)
            .padding(.horizontal, horizontalSizeClass == .regular ? 28 : 18)
            .padding(.top, 12)
            .padding(.bottom, 14)
            .frame(maxWidth: .infinity)
            .background(PostkeyTheme.canvas.opacity(0.96))
        }
    }
}

// MARK: - Cards, Inputs, Badges & Buttons

public struct PostkeyCard<Content: View>: View {
    private let background: Color
    private let borderColor: Color
    private let padding: CGFloat
    private let content: () -> Content

    public init(
        background: Color = PostkeyTheme.surface,
        borderColor: Color = PostkeyTheme.border,
        padding: CGFloat = 16,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.background = background
        self.borderColor = borderColor
        self.padding = padding
        self.content = content
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(background, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(borderColor, lineWidth: 1)
        )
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
            HStack(spacing: 8) {
                if isLoading {
                    ProgressView().tint(.white)
                } else if let icon {
                    Image(systemName: icon)
                        .font(.subheadline.weight(.semibold))
                }
                Text(title)
                    .font(.headline)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .frame(height: 52)
            .background(tint, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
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
            HStack(spacing: 6) {
                if let icon {
                    Image(systemName: icon)
                        .font(.subheadline.weight(.medium))
                }
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .foregroundStyle(foreground)
            .frame(maxWidth: .infinity)
            .frame(height: 46)
            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(PostkeyTheme.border, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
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
        VStack(alignment: .leading, spacing: 6) {
            if let label {
                Text(label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            content()
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(PostkeyTheme.border, lineWidth: 1)
                )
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
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: style.icon)
                .foregroundStyle(style.color)
                .font(.subheadline)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                if let message, !message.isEmpty {
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(style.color.opacity(0.14), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(style.color.opacity(0.35), lineWidth: 1)
        )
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
            .overlay(Capsule().strokeBorder(PostkeyTheme.border, lineWidth: 1))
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
            .font(.caption2.weight(.bold))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(0.16), in: Capsule())
    }
}
