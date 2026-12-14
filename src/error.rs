use thiserror::Error;

/// Process exit codes defined by the TamperTrace CLI specification.
pub mod exit_codes {
    pub const NO_CHANGES: u8 = 0;
    pub const EXPECTED_ONLY: u8 = 1;
    pub const UNEXPECTED_CHANGES: u8 = 2;
    pub const BASELINE_AUTH_FAILED: u8 = 3;
    pub const USAGE_OR_OPERATIONAL: u8 = 4;
}

/// Errors that can occur during TamperTrace execution.
#[derive(Debug, Error)]
pub enum TamperTraceError {
    #[error("{0}")]
    Operational(String),

    #[error("baseline authentication failed: {0}")]
    BaselineAuthFailed(String),
}

impl TamperTraceError {
    /// Map each error variant to the required CLI exit code.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Operational(_) => exit_codes::USAGE_OR_OPERATIONAL,
            Self::BaselineAuthFailed(_) => exit_codes::BASELINE_AUTH_FAILED,
        }
    }
}
