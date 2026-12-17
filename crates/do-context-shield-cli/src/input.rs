//! Shared input handling for one-shot commands: stdin or a bounded file/directory walk.

use crate::cli::PathInputArgs;
use std::fmt;
use std::io::{self, ErrorKind, Read};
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
    /// Byte size of an oversized candidate; zero for a binary skip.
    pub(crate) size: u64,
    /// The `--max-file-bytes` value that excluded an oversized candidate.
    pub(crate) limit: u64,
}

/// A typed `--path` input failure that can be rendered with or without paths.
///
/// The walker never formats diagnostics itself: the command layer chooses
/// whether a message may name the failing path, so a redacted `verify` run
/// cannot leak a file name through stderr or a wrapped error.
#[derive(Debug)]
pub(crate) enum InputError {
    /// The root could not be inspected.
    RootRead {
        path: String,
        detail: String,
        kind: ErrorKind,
    },
    /// The root is neither a regular file nor a directory.
    NotFileOrDir { path: String },
    /// A directory could not be listed.
    List {
        path: String,
        detail: String,
        kind: ErrorKind,
    },
    /// A file or directory entry could not be inspected.
    Stat {
        path: String,
        detail: String,
        kind: ErrorKind,
    },
    /// A document could not be read.
    Read {
        path: String,
        detail: String,
        kind: ErrorKind,
    },
    /// A subdirectory is below more than `--max-depth` levels.
    MaxDepth { path: String, depth: usize },
    /// The tree has more than `--max-files` matching files.
    MaxFiles { limit: usize },
    /// Decoded text exceeds the aggregate `--max-total-bytes` budget.
    Budget { path: String, limit: u64 },
    /// A document is not valid UTF-8.
    InvalidUtf8 { path: String },
    /// An explicit file input is binary.
    ExplicitBinary { path: String },
    /// An explicit file input exceeds `--max-file-bytes`.
    ExplicitOversized { path: String, size: u64, limit: u64 },
    /// No readable text document remains after filtering and skips.
    NoTextFiles { root: String },
    /// The decoded byte accounting overflowed.
    Overflow,
    /// A stdin selection failure that never contains a file path.
    Stdin(String),
}

impl InputError {
    /// Render the diagnostic under the selected path policy.
    pub(crate) fn render(&self, redact_paths: bool) -> String {
        if redact_paths {
            self.redacted()
        } else {
            self.to_string()
        }
    }

    /// A value-free diagnostic for a redacted run: a stable reason, never a path.
    fn redacted(&self) -> String {
        match self {
            Self::RootRead { kind, .. } => format!("cannot read input root ({kind})"),
            Self::NotFileOrDir { .. } => {
                "input path is neither a regular file nor a directory".to_owned()
            }
            Self::List { kind, .. } => format!("cannot list input directory ({kind})"),
            Self::Stat { kind, .. } => format!("cannot stat input entry ({kind})"),
            Self::Read { kind, .. } => format!("cannot read input document ({kind})"),
            Self::MaxDepth { depth, .. } => format!(
                "directory tree exceeds --max-depth {depth}; raise --max-depth or scope the walk with --ext"
            ),
            Self::MaxFiles { limit } => format!(
                "directory contains more than --max-files {limit} matching files; raise --max-files or scope the walk with --ext"
            ),
            Self::Budget { limit, .. } => format!(
                "input is larger than --max-total-bytes {limit}; raise --max-total-bytes or scope the walk with --ext"
            ),
            Self::InvalidUtf8 { .. } => {
                "invalid UTF-8 in input document; refusing to pass undecoded content (fail closed)"
                    .to_owned()
            }
            Self::ExplicitBinary { .. } => {
                "input document is binary; explicit file input must be text".to_owned()
            }
            Self::ExplicitOversized { size, limit, .. } => {
                format!("input document is {size} bytes, above --max-file-bytes {limit}")
            }
            Self::NoTextFiles { .. } => {
                "no text files found (after --ext filtering and binary/size skips)".to_owned()
            }
            Self::Overflow => {
                "input byte accounting overflowed; lower --max-total-bytes".to_owned()
            }
            Self::Stdin(message) => message.clone(),
        }
    }
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootRead { path, detail, .. } => {
                write!(formatter, "cannot read {path}: {detail}")
            }
            Self::NotFileOrDir { path } => {
                write!(
                    formatter,
                    "{path} is neither a regular file nor a directory"
                )
            }
            Self::List { path, detail, .. } => write!(formatter, "cannot list {path}: {detail}"),
            Self::Stat { path, detail, .. } => write!(formatter, "cannot stat {path}: {detail}"),
            Self::Read { path, detail, .. } => write!(formatter, "cannot read {path}: {detail}"),
            Self::MaxDepth { path, depth } => write!(
                formatter,
                "directory tree exceeds --max-depth {depth} at {path}; raise --max-depth or scope the walk with --ext"
            ),
            Self::MaxFiles { limit } => write!(
                formatter,
                "directory contains more than --max-files {limit} matching files; raise --max-files or scope the walk with --ext"
            ),
            Self::Budget { path, limit } => write!(
                formatter,
                "input is larger than --max-total-bytes {limit} at {path}; raise --max-total-bytes or scope the walk with --ext"
            ),
            Self::InvalidUtf8 { path } => write!(
                formatter,
                "invalid UTF-8 in {path}; refusing to pass undecoded content (fail closed)"
            ),
            Self::ExplicitBinary { path } => {
                write!(
                    formatter,
                    "{path} is binary; explicit file input must be text"
                )
            }
            Self::ExplicitOversized { path, size, limit } => {
                write!(
                    formatter,
                    "{path} is {size} bytes, above --max-file-bytes {limit}"
                )
            }
            Self::NoTextFiles { root } => write!(
                formatter,
                "no text files found under {root} (after --ext filtering and binary/size skips)"
            ),
            Self::Overflow => {
                formatter.write_str("input byte accounting overflowed; lower --max-total-bytes")
            }
            Self::Stdin(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for InputError {}

/// Print warnings for skipped candidates, or report ids for a redacted run.
///
/// `scanned` is `Some` only when the command can map a skip to its report id;
/// then the warning names the id and never the path.
pub(crate) fn warn_skipped(skipped: &[SkippedCandidate], scanned: Option<usize>) {
    for (index, candidate) in skipped.iter().enumerate() {
        if let Some(scanned) = scanned {
            eprintln!(
                "skipped {} file: id {}",
                candidate.reason.label(),
                scanned + index + 1
            );
            continue;
        }
        match candidate.reason {
            SkipReason::Binary => eprintln!("skipped binary file: {}", candidate.display),
            SkipReason::Oversized => eprintln!(
                "skipped oversized file: {} ({} bytes > --max-file-bytes {})",
                candidate.display, candidate.size, candidate.limit
            ),
        }
    }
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
pub(crate) fn select(paths: &PathInputArgs) -> Result<Selection, InputError> {
    if let Some(root) = &paths.path {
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
    } else {
        let file = stdin_file(paths.max_total_bytes)
            .map_err(|error| InputError::Stdin(error.to_string()))?;
        Ok(Selection {
            files: vec![file],
            skipped: Vec::new(),
            kind: InputKind::Stdin,
        })
    }
}
