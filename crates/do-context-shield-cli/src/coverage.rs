//! Shared coverage accounting and skip serialization for `--path` reports.
//!
//! `verify --path`, `inspect --path`, and `sanitize --check` report the same
//! coverage shape: scanned documents, the candidates the walker skipped, and
//! whether the selection was covered completely. Skip entries never contain a
//! matched value: only a stable id, an optional path, and the skip reason.

use crate::input::Selection;
use serde::Serialize;

/// One candidate the walker excluded from the selected set.
#[derive(Serialize)]
pub(crate) struct SkippedReport {
    /// Stable 1-based identifier continuing the scanned order.
    pub(crate) id: usize,
    /// Report path; omitted when paths are redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
    /// `binary` or `oversized`; never a value or a size.
    pub(crate) reason: &'static str,
}

/// How much of the selection a report covers.
#[derive(Serialize)]
pub(crate) struct Coverage {
    /// False when a selected candidate was skipped.
    pub(crate) complete: bool,
    /// Documents plus skipped candidates the selection included.
    pub(crate) selected: usize,
    /// Documents actually scanned.
    pub(crate) scanned: usize,
}

/// Build the coverage summary and skip list for one selection.
///
/// `redact` omits report paths, so only stable ids remain.
pub(crate) fn summarize(selection: &Selection, redact: bool) -> (Coverage, Vec<SkippedReport>) {
    let scanned = selection.files.len();
    let skipped: Vec<SkippedReport> = selection
        .skipped
        .iter()
        .enumerate()
        .map(|(index, candidate)| SkippedReport {
            id: scanned + index + 1,
            path: if redact {
                None
            } else {
                Some(candidate.display.clone())
            },
            reason: candidate.reason.label(),
        })
        .collect();
    let coverage = Coverage {
        complete: skipped.is_empty(),
        selected: scanned + selection.skipped.len(),
        scanned,
    };
    (coverage, skipped)
}
