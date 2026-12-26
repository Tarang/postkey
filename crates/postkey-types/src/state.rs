use crate::TypesError;
use serde::{Deserialize, Serialize};

/// Strict approval workflow state machine (DESIGN.md §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalState {
    Quoted,
    PendingApproval,
    Rejected,
    Cancelled,
    ExpiredUnsigned,
    Signing,
    Signed,
    Submitted,
    SubmissionUnknown,
    Included,
    Reverted,
    Confirmed,
    Finalized,
}

impl ApprovalState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            ApprovalState::Rejected
                | ApprovalState::Cancelled
                | ApprovalState::ExpiredUnsigned
                | ApprovalState::Reverted
                | ApprovalState::Finalized
        )
    }

    /// True if spend/nonce reservation must remain held (including `SUBMISSION_UNKNOWN`!).
    pub const fn holds_reservation(self) -> bool {
        matches!(
            self,
            ApprovalState::PendingApproval
                | ApprovalState::Signing
                | ApprovalState::Signed
                | ApprovalState::Submitted
                | ApprovalState::SubmissionUnknown
                | ApprovalState::Included
        )
    }

    /// Strict allowed state transitions.
    pub const fn can_transition_to(self, next: ApprovalState) -> bool {
        use ApprovalState::*;
        match (self, next) {
            (Quoted, PendingApproval) => true,
            (PendingApproval, Rejected | Cancelled | ExpiredUnsigned | Signing) => true,
            (Signing, Signed | Rejected | ExpiredUnsigned) => true,
            (Signed, Submitted | SubmissionUnknown) => true,
            (Submitted, SubmissionUnknown | Included | Reverted | Confirmed | Finalized) => true,
            // SUBMISSION_UNKNOWN can ONLY resolve via chain reconciliation — NEVER reset to retry!
            (SubmissionUnknown, Included | Reverted | Confirmed | Finalized) => true,
            (Included, Reverted | Confirmed | Finalized) => true,
            (Confirmed, Finalized) => true,
            _ => false,
        }
    }

    pub fn transition(self, next: ApprovalState) -> Result<ApprovalState, TypesError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(TypesError::InvalidStateTransition {
                from: self,
                to: next,
            })
        }
    }

    /// Maps an approval state to the non-colliding `postkey` CLI exit code.
    pub const fn cli_exit_code(self) -> CliExitCode {
        match self {
            ApprovalState::Confirmed | ApprovalState::Finalized => CliExitCode::Ok,
            ApprovalState::Rejected | ApprovalState::Cancelled => CliExitCode::Rejected,
            ApprovalState::ExpiredUnsigned => CliExitCode::ExpiredUnsigned,
            ApprovalState::Reverted => CliExitCode::Reverted,
            ApprovalState::SubmissionUnknown => CliExitCode::SubmissionUnknownDoNotRetry,
            ApprovalState::Quoted
            | ApprovalState::PendingApproval
            | ApprovalState::Signing
            | ApprovalState::Signed
            | ApprovalState::Submitted
            | ApprovalState::Included => CliExitCode::PendingOrTimeout,
        }
    }
}

/// Safe non-colliding CLI exit codes (DESIGN.md §7.2 — avoids `clap` exit code `2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CliExitCode {
    Ok = 0,
    TransportOrInternalError = 1,
    CliUsageError = 2,
    Rejected = 10,
    ExpiredUnsigned = 11,
    PolicyBlocked = 12,
    WalletFrozen = 13,
    PendingOrTimeout = 14,
    Reverted = 15,
    SubmissionUnknownDoNotRetry = 16,
    AuthRequired = 17,
    UnsupportedOperation = 18,
}

impl CliExitCode {
    pub const fn code(self) -> i32 {
        self as u8 as i32
    }

    /// Maps Worker error codes (`#10`) to exact CLI exit codes.
    pub fn from_worker_error_code(code: &str) -> Self {
        match code {
            "WALLET_FROZEN" => Self::WalletFrozen,
            "POLICY_BLOCKED" | "AGENT_MUTED" | "AGENT_COOLDOWN" => Self::PolicyBlocked,
            "AUTH_REQUIRED"
            | "TOKEN_REVOKED"
            | "TOKEN_EXPIRED"
            | "INSUFFICIENT_SCOPE"
            | "UNAUTHORIZED" => Self::AuthRequired,
            "UNSUPPORTED_OPERATION" => Self::UnsupportedOperation,
            "SUBMISSION_UNKNOWN" => Self::SubmissionUnknownDoNotRetry,
            "EXPIRED_UNSIGNED" | "QUOTE_EXPIRED" => Self::ExpiredUnsigned,
            "REJECTED" | "CANCELLED" => Self::Rejected,
            _ => Self::TransportOrInternalError,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_unknown_cannot_rollback_or_release_reservation() {
        assert!(ApprovalState::SubmissionUnknown.holds_reservation());
        assert!(!ApprovalState::SubmissionUnknown.can_transition_to(ApprovalState::PendingApproval));
        assert!(!ApprovalState::SubmissionUnknown.can_transition_to(ApprovalState::Cancelled));
        assert!(!ApprovalState::SubmissionUnknown.can_transition_to(ApprovalState::Quoted));
        assert!(ApprovalState::SubmissionUnknown.can_transition_to(ApprovalState::Confirmed));
        assert!(ApprovalState::SubmissionUnknown.can_transition_to(ApprovalState::Reverted));
        assert_eq!(ApprovalState::SubmissionUnknown.cli_exit_code().code(), 16);
    }

    #[test]
    fn exit_codes_never_collide_with_clap_2() {
        let codes = [
            CliExitCode::Ok.code(),
            CliExitCode::TransportOrInternalError.code(),
            CliExitCode::CliUsageError.code(),
            CliExitCode::Rejected.code(),
            CliExitCode::ExpiredUnsigned.code(),
            CliExitCode::PolicyBlocked.code(),
            CliExitCode::WalletFrozen.code(),
            CliExitCode::PendingOrTimeout.code(),
            CliExitCode::Reverted.code(),
            CliExitCode::SubmissionUnknownDoNotRetry.code(),
            CliExitCode::AuthRequired.code(),
            CliExitCode::UnsupportedOperation.code(),
        ];
        assert_eq!(CliExitCode::CliUsageError.code(), 2);
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len());

        // Verify real Worker error codes map to exact semantic exit codes
        assert_eq!(CliExitCode::from_worker_error_code("TOKEN_EXPIRED").code(), 17);
        assert_eq!(CliExitCode::from_worker_error_code("INSUFFICIENT_SCOPE").code(), 17);
        assert_eq!(CliExitCode::from_worker_error_code("AGENT_COOLDOWN").code(), 12);
        assert_eq!(CliExitCode::from_worker_error_code("QUOTE_EXPIRED").code(), 11);
        assert_eq!(CliExitCode::from_worker_error_code("CANCELLED").code(), 10);
    }
}
