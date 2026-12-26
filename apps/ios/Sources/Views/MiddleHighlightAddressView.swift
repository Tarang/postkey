import SwiftUI

/// Displays a FULL 42-character chunked EVM address with the **MIDDLE 16 characters** highlighted.
///
/// Per DESIGN.md §5.2 & anti-address-poisoning rules:
/// - NEVER truncates new recipient addresses to `0x1234...5678`.
/// - NEVER asks the user to confirm only the last 6 characters (which address poisoners grind!).
/// - Visually highlights the middle chunks so lookalike poisoning attacks stand out immediately.
public struct MiddleHighlightAddressView: View {
    public let address: String
    public let emphasizeMiddle: Bool

    public init(address: String, emphasizeMiddle: Bool = true) {
        self.address = address
        self.emphasizeMiddle = emphasizeMiddle
    }

    public var body: some View {
        let chunks = AddressFormatting.chunkWithMiddleHighlight(address)
        VStack(alignment: .leading, spacing: 8) {
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 52), spacing: 5)],
                alignment: .leading,
                spacing: 6
            ) {
                ForEach(chunks) { chunk in
                    Text(chunk.text)
                        .font(.system(.callout, design: .monospaced))
                        .fontWeight(chunk.isMiddleHighlighted && emphasizeMiddle ? .bold : .regular)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(
                                    chunk.isMiddleHighlighted && emphasizeMiddle
                                        ? PostkeyTheme.amber.opacity(0.28)
                                        : PostkeyTheme.surfaceElevated
                                )
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(
                                    chunk.isMiddleHighlighted && emphasizeMiddle
                                        ? PostkeyTheme.amber
                                        : PostkeyTheme.border.opacity(0.7),
                                    lineWidth: 1
                                )
                        )
                        .foregroundStyle(
                            chunk.isPrefix
                                ? PostkeyTheme.textMuted
                                : (chunk.isMiddleHighlighted && emphasizeMiddle ? PostkeyTheme.amber : PostkeyTheme.textPrimary)
                        )
                }
            }
            .accessibilityLabel(AddressFormatting.accessibleMiddleHighlightDescription(address))

            if emphasizeMiddle {
                Label("Check the highlighted MIDDLE characters — scammers fake only the start and end.", systemImage: "eye.trianglebadge.exclamationmark")
                    .font(.caption2)
                    .foregroundStyle(PostkeyTheme.amber)
            }
        }
    }
}
