//! Shared input handling for one-shot commands: stdin or a bounded file/directory walk.

use crate::cli::PathInputArgs;
use std::io::{self, Read};
use std::path::PathBuf;

#[cfg(test)]
mod tests;
mod walk;

use walk::load_path;

/// Display name for the stdin payload.
pub(crate) const STDIN_DISPLAY: &str = "<stdin>";

/// Display name for a stdin-sourced document.
const STDIN_PATH: &str = "";

/// One loaded text document.
pub(crate) struct LoadedFile {
    /// Real path; empty for the stdin payload.
    pub(crate) path: PathBuf,
    /// Native path below the walk root; `None` for stdin and for an explicit
    /// file. Destination targets join this to keep every byte of a name, which
    /// a display string cannot guarantee.
    pub(crate) relative: Option<PathBuf>,
    /// How the document is named in headers, reports, and errors.
    pub(crate) display: String,
    /// Decoded text content.
    pub(crate) content: String,
}

/// Shape of an input selection, used to pick the output mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputKind {
    /// The stdin payload (a single unnamed document).
    Stdin,
    /// One explicitly named file.
    File,
    /// A directory walk.
    Dir,
}

/// One `--path` selection: the documents to process, the candidates the walker
/// excluded, and the shape of the input.
pub(crate) struct Selection {
    /// Decoded documents in the walker's sorted order.
    pub(crate) files: Vec<LoadedFile>,
    /// Candidates excluded from the selected set (binary or oversized).
    pub(crate) skipped: Vec<SkippedCandidate>,
    /// The input shape, used to pick the output or report mode.
    pub(crate) kind: InputKind,
}

/// A candidate the walker excluded from the selected set.
pub(crate) struct SkippedCandidate {
    /// How the candidate is named in reports.
    pub(crate) display: String,
    /// Why it was excluded; never the file's content.
    pub(crate) reason: SkipReason,
}

/// Why the walker excluded a candidate from the selected set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SkipReason {
    /// A NUL byte in the leading probe marks the file binary.
    Binary,
    /// Larger than the per-file byte cap.
    Oversized,
}

impl SkipReason {
    /// Stable report label, never a value or a size.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Oversized => "oversized",
        }
    }
}

/// Bounds and filters for a `--path` directory walk.
#[derive(Clone, Debug)]
pub(crate) struct WalkLimits {
    /// Maximum depth below the root; exceeding it fails closed.
    pub(crate) max_depth: usize,
    /// Maximum number of matching files; exceeding it fails closed.
    pub(crate) max_files: usize,
    /// Per-file size cap in bytes; larger files are skipped with a warning.
    pub(crate) max_file_bytes: u64,
    /// Aggregate decoded-text budget in bytes; `None` is unbounded.
    pub(crate) max_total_bytes: Option<u64>,
    /// Lowercase extensions without the leading dot; `None` includes every file.
    pub(crate) extensions: Option<Vec<String>>,
}

/// Read the complete stdin payload used by one-shot text commands.
///
/// # Errors
///
/// Returns an I/O error when stdin cannot be read as UTF-8 text.
pub(crate) fn read_stdin() -> Result<String, Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    Ok(input)
}

/// The stdin payload as one document, bounded by `limit` when set.
///
/// # Errors
///
/// Returns an I/O error when stdin cannot be read as UTF-8 text, or an error
/// when the payload is larger than `limit`.
pub(crate) fn stdin_file(limit: Option<u64>) -> Result<LoadedFile, Box<dyn std::error::Error>> {
    Ok(LoadedFile {
        path: PathBuf::from(STDIN_PATH),
        relative: None,
        display: STDIN_DISPLAY.to_owned(),
        content: read_stdin_bounded(limit)?,
    })
}

/// Read stdin, stopping one byte past an optional budget.
///
/// # Errors
///
/// Returns an error when the payload exceeds `limit` or is not UTF-8 text. A
/// truncated prefix is never decoded and never returned.
fn read_stdin_bounded(limit: Option<u64>) -> Result<String, Box<dyn std::error::Error>> {
    let Some(limit) = limit else {
        return read_stdin();
    };
    let mut bytes = Vec::new();
    io::stdin()
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "stdin is larger than --max-total-bytes {limit}; raise the limit or send less text"
        )
        .into());
    }
    String::from_utf8(bytes).map_err(|_| {
        "stdin is not valid UTF-8; refusing to pass undecoded content (fail closed)".into()
    })
}

/// Normalize `--ext` values: trimmed, lowercased, without a leading dot.
///
/// Returns `None` when no usable extension remains (unfiltered walk).
pub(crate) fn normalize_extensions(raw: &[String]) -> Option<Vec<String>> {
    let mut extensions: Vec<String> = raw
        .iter()
        .map(|value| value.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    extensions.sort();
    extensions.dedup();
    if extensions.is_empty() {
        None
    } else {
        Some(extensions)
    }
}

/// The stdin payload, or the documents selected by `--path`.
///
/// # Errors
///
/// Returns an error when a `--path` root is unreadable, a walk bound or the
/// aggregate text budget is exceeded, or a document cannot be decoded as UTF-8
/// text.
pub(crate) fn select(paths: &PathInputArgs) -> Result<Selection, Box<dyn std::error::Error>> {
    match &paths.path {
        Some(root) => {
            let limits = WalkLimits {
                max_depth: paths.max_depth,
                max_files: paths.max_files,
                max_file_bytes: paths.max_file_bytes,
                max_total_bytes: paths.max_total_bytes,
                extensions: normalize_extensions(&paths.ext),
            };
            let (files, skipped, kind) = load_path(root, &limits)?;
            Ok(Selection {
                files,
                skipped,
                kind,
            })
        }
        None => Ok(Selection {
            files: vec![stdin_file(paths.max_total_bytes)?],
            skipped: Vec::new(),
            kind: InputKind::Stdin,
        }),
    }
}
