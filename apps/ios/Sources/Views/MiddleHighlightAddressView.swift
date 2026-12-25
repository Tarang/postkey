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
        VStack(alignment: .leading, spacing: 6) {
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 52), spacing: 4)],
                alignment: .leading,
                spacing: 6
            ) {
                ForEach(chunks) { chunk in
                    Text(chunk.text)
                        .font(.system(.callout, design: .monospaced))
                        .fontWeight(chunk.isMiddleHighlighted && emphasizeMiddle ? .bold : .regular)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 3)
                        .background(
                            RoundedRectangle(cornerRadius: 5)
                                .fill(
                                    chunk.isMiddleHighlighted && emphasizeMiddle
                                        ? Color.orange.opacity(0.28)
                                        : Color.secondary.opacity(0.10)
                                )
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5)
                                .strokeBorder(
                                    chunk.isMiddleHighlighted && emphasizeMiddle
                                        ? Color.orange
                                        : Color.clear,
                                    lineWidth: 1
                                )
                        )
                        .foregroundStyle(chunk.isPrefix ? .secondary : .primary)
                }
            }
            .accessibilityLabel(AddressFormatting.accessibleMiddleHighlightDescription(address))

            if emphasizeMiddle {
                Label("Verify the highlighted MIDDLE characters — poisoners spoof only start & end.", systemImage: "eye.trianglebadge.exclamationmark")
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }
        }
    }
}
