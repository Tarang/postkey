import SwiftUI

/// Spell out the entire address. Four columns place the middle sixteen
/// characters in a single row, with fewer columns as text size increases.
public struct MiddleHighlightAddressView: View {
    public let address: String
    public let emphasizeMiddle: Bool

    public init(address: String, emphasizeMiddle: Bool = true) {
        self.address = address
        self.emphasizeMiddle = emphasizeMiddle
    }

    public var body: some View {
        let chunks = AddressFormatting.chunkWithMiddleHighlight(address)
        VStack(alignment: .leading, spacing: 9) {
            AddressGrid {
                ForEach(chunks) { chunk in
                    let focus = emphasizeMiddle && chunk.isMiddleHighlighted
                    Text(verbatim: chunk.text)
                        .font(.system(.body, design: .monospaced, weight: focus ? .bold : .medium))
                        .foregroundStyle(chunk.isPrefix ? PostkeyTheme.textSecondary : PostkeyTheme.textPrimary)
                        .fixedSize()
                        .padding(.horizontal, 4)
                        .padding(.vertical, 5)
                        .background {
                            if focus {
                                RoundedRectangle(cornerRadius: 7)
                                    .fill(PostkeyTheme.amber.opacity(0.18))
                                    .overlay(alignment: .bottom) {
                                        Capsule().fill(PostkeyTheme.amber).frame(height: 2).padding(.horizontal, 5)
                                    }
                            }
                        }
                }
            }
            .environment(\.layoutDirection, .leftToRight)
            .padding(10)
            .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 16))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(verbatim: chunks.map(\.text).joined(separator: " ")).speechSpellsOutCharacters())
            .accessibilityHint(emphasizeMiddle ? "Check all characters, including the middle sixteen." : "")
            if emphasizeMiddle {
                Text("Check every group, especially the underlined middle.")
                    .font(.footnote)
                    .foregroundStyle(PostkeyTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Measure whole groups before wrapping. Keep groups near each other on an
/// unfolded display and never shrink a single digit to make a row fit.
private struct AddressGrid: Layout {
    private let gap: CGFloat = 4

    private func metrics(width: CGFloat?, subviews: Subviews) -> (size: CGSize, columns: Int, rowHeight: CGFloat) {
        let groups = subviews.map { $0.sizeThatFits(.unspecified) }
        let cellWidth = groups.map(\.width).max() ?? 0
        let rowHeight = groups.map(\.height).max() ?? 0
        let ideal = 4 * cellWidth + 3 * gap
        let available = width.flatMap { $0.isFinite ? max($0, cellWidth) : nil } ?? ideal
        let columns = max(1, Int((min(available, ideal) + gap) / (cellWidth + gap)))
        let rows = (groups.count + columns - 1) / columns
        return (CGSize(width: available, height: max(0, CGFloat(rows) * (rowHeight + gap) - gap)), columns, rowHeight)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        metrics(width: proposal.width, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let grid = metrics(width: bounds.width, subviews: subviews)
        let step = min((bounds.width + gap) / CGFloat(grid.columns), grid.rowHeight * 2.5)
        let start = bounds.midX - step * CGFloat(grid.columns - 1) / 2
        for (index, group) in subviews.enumerated() {
            let x = start + CGFloat(index % grid.columns) * step
            let y = bounds.minY + CGFloat(index / grid.columns) * (grid.rowHeight + gap)
            group.place(at: CGPoint(x: x, y: y), anchor: .top, proposal: .unspecified)
        }
    }
}
