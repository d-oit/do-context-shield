//! Process exit status shared by the dispatcher and `verify`.
//!
//! `verify` must tell a finding apart from a scan that never completed, so its
//! failures carry the status they report. Every other command keeps the
//! established statuses: 0 on success, 1 on any failure, 2 from argument
//! parsing.

/// Exit status of one CLI process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExitStatus {
    /// The command completed and nothing met a threshold (0).
    Clean,
    /// The command completed and met its threshold, or it failed (1).
    Failed,
    /// The invocation or configuration is invalid (2).
    InvalidInvocation,
    /// The scan or report could not complete (3).
    Incomplete,
}

impl ExitStatus {
    /// The process exit code for this status.
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Failed => 1,
            Self::InvalidInvocation => 2,
            Self::Incomplete => 3,
        }
    }
}

/// A command failure and the status it reports.
#[derive(Debug)]
pub(crate) struct Failure {
    /// The status the process reports for this failure.
    pub(crate) status: ExitStatus,
    /// The value-free diagnostic.
    pub(crate) error: Box<dyn std::error::Error>,
}

impl Failure {
    /// A scan or report that could not complete.
    pub(crate) fn incomplete(error: impl Into<Box<dyn std::error::Error>>) -> Self {
        Self {
            status: ExitStatus::Incomplete,
            error: error.into(),
        }
    }

    /// A command failure with the established status 1.
    pub(crate) fn failed(error: impl Into<Box<dyn std::error::Error>>) -> Self {
        Self {
            status: ExitStatus::Failed,
            error: error.into(),
        }
    }
}

/// A plain command error reports the established status 1.
impl From<Box<dyn std::error::Error>> for Failure {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        Self::failed(error)
    }
}
