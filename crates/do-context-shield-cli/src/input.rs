//! Shared input handling for one-shot commands: stdin or a bounded file/directory walk.

use crate::cli::PathInputArgs;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Display name for the stdin payload.
pub(crate) const STDIN_DISPLAY: &str = "<stdin>";

/// Bytes probed for a NUL byte when classifying a file as binary.
const BINARY_PROBE_BYTES: usize = 8192;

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

/// One walk result: decoded documents, structured skips, and the input shape.
type WalkResult = (Vec<LoadedFile>, Vec<SkippedCandidate>, InputKind);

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

/// The stdin payload as one document.
///
/// # Errors
///
/// Returns an I/O error when stdin cannot be read as UTF-8 text.
pub(crate) fn stdin_file() -> Result<LoadedFile, Box<dyn std::error::Error>> {
    Ok(LoadedFile {
        path: PathBuf::from(STDIN_PATH),
        relative: None,
        display: STDIN_DISPLAY.to_owned(),
        content: read_stdin()?,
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
/// Returns an error when a `--path` root is unreadable, a walk bound is
/// exceeded, or a document cannot be decoded as UTF-8 text.
pub(crate) fn select(paths: &PathInputArgs) -> Result<Selection, Box<dyn std::error::Error>> {
    match &paths.path {
        Some(root) => {
            let limits = WalkLimits {
                max_depth: paths.max_depth,
                max_files: paths.max_files,
                max_file_bytes: paths.max_file_bytes,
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
            files: vec![stdin_file()?],
            skipped: Vec::new(),
            kind: InputKind::Stdin,
        }),
    }
}

/// Load one explicit file, or walk a directory under `limits`.
///
/// A directory walk is deterministic (sorted paths), includes hidden files,
/// and never follows symlinks. Binary and oversized files are skipped with a
/// warning on stderr and returned as structured skips, so a caller can report
/// incomplete coverage; undecodable content, a tree deeper than `max_depth`, or
/// more than `max_files` matching files fail the call closed.
///
/// # Errors
///
/// Returns an error when the root is missing or neither file nor directory,
/// when a walk bound is exceeded, or when a candidate file cannot be decoded
/// as UTF-8 text.
pub(crate) fn load_path(
    root: &Path,
    limits: &WalkLimits,
) -> Result<WalkResult, Box<dyn std::error::Error>> {
    let metadata = fs::symlink_metadata(root)
        .map_err(|error| format!("cannot read {}: {error}", root.display()))?;
    if metadata.is_file() {
        return Ok((
            vec![load_explicit_file(root, limits)?],
            Vec::new(),
            InputKind::File,
        ));
    }
    if metadata.is_dir() {
        let (files, skipped) = walk_directory(root, limits)?;
        return Ok((files, skipped, InputKind::Dir));
    }
    Err(format!(
        "{} is neither a regular file nor a directory",
        root.display()
    )
    .into())
}

/// One decoded file read outcome.
enum FileRead {
    Text(String),
    Binary,
    Oversized { size: u64 },
}

/// Load an explicitly named file: every skip condition becomes an error,
/// because the caller asked for exactly this file.
fn load_explicit_file(
    path: &Path,
    limits: &WalkLimits,
) -> Result<LoadedFile, Box<dyn std::error::Error>> {
    let display = path.display().to_string();
    match read_file(path, limits)? {
        FileRead::Text(content) => Ok(LoadedFile {
            path: path.to_path_buf(),
            relative: None,
            display,
            content,
        }),
        FileRead::Binary => {
            Err(format!("{display} is binary; explicit file input must be text").into())
        }
        FileRead::Oversized { size } => Err(format!(
            "{display} is {size} bytes, above --max-file-bytes {}",
            limits.max_file_bytes
        )
        .into()),
    }
}

/// Walk `root` in sorted order under `limits`, skipping binary and oversized
/// files with a warning on stderr and a structured skip for the caller.
fn walk_directory(
    root: &Path,
    limits: &WalkLimits,
) -> Result<(Vec<LoadedFile>, Vec<SkippedCandidate>), Box<dyn std::error::Error>> {
    let mut candidates = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for entry in
            fs::read_dir(&dir).map_err(|error| format!("cannot list {}: {error}", dir.display()))?
        {
            let entry = entry.map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
            let path = entry.path();
            // `symlink_metadata` never follows: a symlinked file or directory
            // is excluded, which keeps the walk deterministic and cycle-free.
            let file_type = fs::symlink_metadata(&path)
                .map_err(|error| format!("cannot stat {}: {error}", path.display()))?
                .file_type();
            if file_type.is_symlink() {
                continue;
            }
            // Only recurse into directories and include regular files.
            // FIFOs or devices can block on reads; sockets are not context files.
            if file_type.is_dir() {
                let child_depth = depth + 1;
                if child_depth > limits.max_depth {
                    return Err(format!(
                        "directory tree exceeds --max-depth {} at {}; raise --max-depth or scope the walk with --ext",
                        limits.max_depth,
                        path.display()
                    )
                    .into());
                }
                stack.push((path, child_depth));
            } else if file_type.is_file() && matches_extension(&path, limits.extensions.as_deref())
            {
                if candidates.len() == limits.max_files {
                    return Err(format!(
                        "directory contains more than --max-files {} matching files; raise --max-files or scope the walk with --ext",
                        limits.max_files
                    )
                    .into());
                }
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    let mut files = Vec::with_capacity(candidates.len());
    let mut skipped = Vec::new();
    for path in candidates {
        // Kept native (not a display string): destination targets join it.
        let relative = path
            .strip_prefix(root)
            .unwrap_or(path.as_path())
            .to_path_buf();
        // Reports and output headers use one platform-independent separator.
        // Joining components preserves literal backslashes in Unix filenames.
        let display = relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        match read_file(&path, limits)? {
            FileRead::Text(content) => files.push(LoadedFile {
                path,
                relative: Some(relative),
                display,
                content,
            }),
            FileRead::Binary => {
                eprintln!("skipped binary file: {display}");
                skipped.push(SkippedCandidate {
                    display,
                    reason: SkipReason::Binary,
                });
            }
            FileRead::Oversized { size } => {
                eprintln!(
                    "skipped oversized file: {display} ({size} bytes > --max-file-bytes {})",
                    limits.max_file_bytes
                );
                skipped.push(SkippedCandidate {
                    display,
                    reason: SkipReason::Oversized,
                });
            }
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no text files found under {} (after --ext filtering and binary/size skips)",
            root.display()
        )
        .into());
    }
    Ok((files, skipped))
}

/// Read and classify one file under `limits`.
///
/// # Errors
///
/// Returns an error when the file cannot be read, or when its bytes are not
/// valid UTF-8: undecoded content never passes through.
fn read_file(path: &Path, limits: &WalkLimits) -> Result<FileRead, Box<dyn std::error::Error>> {
    let size = fs::metadata(path)
        .map_err(|error| format!("cannot stat {}: {error}", path.display()))?
        .len();
    if size > limits.max_file_bytes {
        return Ok(FileRead::Oversized { size });
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if is_binary(&bytes) {
        return Ok(FileRead::Binary);
    }
    String::from_utf8(bytes).map(FileRead::Text).map_err(|_| {
        format!(
            "invalid UTF-8 in {}; refusing to pass undecoded content (fail closed)",
            path.display()
        )
        .into()
    })
}

/// A leading NUL byte in the first [`BINARY_PROBE_BYTES`] marks a binary file.
fn is_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(BINARY_PROBE_BYTES)];
    probe.contains(&0)
}

/// Whether `path`'s extension matches the optional filter (case-insensitive).
fn matches_extension(path: &Path, extensions: Option<&[String]>) -> bool {
    let Some(extensions) = extensions else {
        return true;
    };
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .or_else(|| {
            // Path::extension() intentionally returns None for a lone dotfile
            // such as ".env"; treat its name as the extension for filtering.
            let name = path.file_name()?.to_str()?;
            name.strip_prefix('.')
                .filter(|extension| !extension.is_empty() && !extension.contains('.'))
        });
    let Some(extension) = extension else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    extensions.iter().any(|allowed| allowed == &extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_files: usize, max_depth: usize, max_file_bytes: u64) -> WalkLimits {
        WalkLimits {
            max_depth,
            max_files,
            max_file_bytes,
            extensions: None,
        }
    }

    #[test]
    fn binary_probe_detects_leading_nul_only() {
        assert!(is_binary(&[b'a', 0, b'b']));
        assert!(!is_binary(b"plain text\n"));
        // A NUL beyond the probe window does not classify the file.
        let mut bytes = vec![b'a'; BINARY_PROBE_BYTES];
        bytes.push(0);
        assert!(!is_binary(&bytes));
    }

    #[test]
    fn extensions_normalize_case_and_dots() {
        let raw = vec![" .TXT ".to_owned(), "Log".to_owned(), ".md".to_owned()];
        assert_eq!(
            normalize_extensions(&raw),
            Some(vec!["log".to_owned(), "md".to_owned(), "txt".to_owned()])
        );
        assert_eq!(normalize_extensions(&[]), None);
        assert_eq!(normalize_extensions(&[".".to_owned()]), None);
    }

    #[test]
    fn walk_is_sorted_and_includes_hidden_files() {
        let dir = tempdir();
        let root = dir.path().join("ctx");
        std::fs::create_dir_all(root.join("b")).unwrap_or_else(|error| panic!("mkdir: {error}"));
        std::fs::create_dir_all(root.join("a")).unwrap_or_else(|error| panic!("mkdir: {error}"));
        for relative in ["b/2.txt", "a/1.txt", ".env"] {
            std::fs::write(root.join(relative), "mail bob@example.com")
                .unwrap_or_else(|error| panic!("write {relative}: {error}"));
        }
        let (files, _, kind) =
            load_path(&root, &limits(10, 4, 4096)).unwrap_or_else(|error| panic!("walk: {error}"));
        assert_eq!(kind, InputKind::Dir);
        let displays: Vec<&str> = files.iter().map(|file| file.display.as_str()).collect();
        assert_eq!(displays, vec![".env", "a/1.txt", "b/2.txt"]);
    }

    #[test]
    fn walk_fails_closed_on_bounds() {
        let dir = tempdir();
        let root = dir.path().join("deep/a/b/c/d");
        std::fs::create_dir_all(&root).unwrap_or_else(|error| panic!("mkdir: {error}"));
        std::fs::write(root.join("x.txt"), "text").unwrap_or_else(|error| panic!("write: {error}"));
        let error = match load_path(dir.path().join("deep").as_path(), &limits(10, 3, 4096)) {
            Err(error) => error.to_string(),
            Ok((_, _, kind)) => panic!("expected a depth failure, walked {kind:?}"),
        };
        assert!(error.contains("--max-depth"), "{error}");
        std::fs::remove_dir_all(dir.path().join("deep"))
            .unwrap_or_else(|error| panic!("cleanup: {error}"));
        let root = dir.path().join("many");
        std::fs::create_dir_all(&root).unwrap_or_else(|error| panic!("mkdir: {error}"));
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(root.join(name), "text")
                .unwrap_or_else(|error| panic!("write: {error}"));
        }
        let error = match load_path(&root, &limits(2, 4, 4096)) {
            Err(error) => error.to_string(),
            Ok((_, _, kind)) => panic!("expected a file-count failure, walked {kind:?}"),
        };
        assert!(error.contains("--max-files"), "{error}");
    }

    /// A fresh temporary directory, removed when the handle drops.
    fn tempdir() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("cannot create a temp directory: {error}"),
        }
    }
}
