use thiserror::Error;

/// Process exit codes defined by the TamperTrace CLI specification.
pub mod exit_codes {
    pub const NO_CHANGES: u8 = 0;
    pub const USAGE_OR_OPERATIONAL: u8 = 4;
}

/// Errors that can occur during TamperTrace execution.
#[derive(Debug, Error)]
pub enum TamperTraceError {
    #[error("{0}")]
    Operational(String),
}

impl TamperTraceError {
    /// Map each error variant to the required CLI exit code.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Operational(_) => exit_codes::USAGE_OR_OPERATIONAL,
        }
    }
}
