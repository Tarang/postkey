import Darwin
import Foundation

/// Secure memory hygiene helpers ensuring transient cryptographic wrapping buffers
/// are deterministically wiped via C11 `memset_s` and NEVER converted to Swift `String`.
public enum SecureMemory {
    /// Overwrites a mutable byte buffer using `memset_s` (resistant to dead-store elimination).
    public static func zeroize(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        _ = memset_s(base, buffer.count, 0, buffer.count)
    }

    /// Overwrites a mutable `Data` buffer in-place and resets its count to zero.
    public static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        let count = data.count
        data.withUnsafeMutableBytes { rawBuffer in
            zeroize(rawBuffer)
        }
        data.removeAll(keepingCapacity: false)
        _ = count
    }

    /// Runs a scoped closure over a transient secret byte buffer and guarantees wipe on scope exit.
    public static func withZeroizedData<T>(_ initial: Data, _ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        var copy = initial
        defer { zeroize(&copy) }
        return try copy.withUnsafeBytes { rawBuffer in
            try body(rawBuffer)
        }
    }
}

/// Strictly bounded allowed OAuth/Bearer scopes (DESIGN.md §7.1).
/// Spending/signing/approval/device-registration scopes are NEVER permitted.
public enum AllowedAgentScope: String, Codable, Sendable, CaseIterable, Identifiable {
    case portfolioRead = "portfolio:read"
    case inspectRead = "inspect:read"
    case quoteCreate = "quote:create"
    case approvalRequest = "approval:request"
    case approvalRead = "approval:read"
    case approvalCancel = "approval:cancel"

    public var id: String { rawValue }

    public var humanDescription: String {
        switch self {
        case .portfolioRead: return "Read pocket balances"
        case .inspectRead: return "Inspect recipient addresses & risk flags"
        case .quoteCreate: return "Create typed transfer & swap quotes"
        case .approvalRequest: return "Submit approval requests to your phone"
        case .approvalRead: return "Check status of pending/completed approvals"
        case .approvalCancel: return "Cancel pending approvals"
        }
    }

    public static func isAllowed(_ scope: String) -> Bool {
        AllowedAgentScope(rawValue: scope) != nil
    }

    public static func forbiddenScopes(in requested: [String]) -> [String] {
        requested.filter { !isAllowed($0) }
    }
}
