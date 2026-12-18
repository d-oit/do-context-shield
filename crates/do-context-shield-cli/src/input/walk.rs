//! Bounded, deterministic file walking and budgeted reads for `--path` input.

use super::{InputError, InputKind, LoadedFile, SkipReason, SkippedCandidate, WalkLimits};
use std::fs;
use std::io::Read;
use std::path::Path;

/// Bytes probed for a NUL byte when classifying a file as binary.
pub(super) const BINARY_PROBE_BYTES: usize = 8192;

/// One walk result: decoded documents, structured skips, and the input shape.
pub(super) type WalkResult = (Vec<LoadedFile>, Vec<SkippedCandidate>, InputKind);

/// The part of the aggregate text budget already consumed by one call.
#[derive(Clone, Copy, Debug)]
pub(super) struct Budget {
    /// The configured total limit.
    pub(super) limit: u64,
    /// Decoded text bytes already accounted for.
    pub(super) used: u64,
}

impl Budget {
    /// Bytes still available to this document.
    fn remaining(self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    /// The fail-closed error for a document above the budget.
    fn over(self, path: &Path) -> InputError {
        InputError::Budget {
            path: path.display().to_string(),
            limit: self.limit,
        }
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
pub(crate) fn load_path(root: &Path, limits: &WalkLimits) -> Result<WalkResult, InputError> {
    let metadata = fs::symlink_metadata(root).map_err(|error| InputError::RootRead {
        path: root.display().to_string(),
        detail: error.to_string(),
        kind: error.kind(),
    })?;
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
    Err(InputError::NotFileOrDir {
        path: root.display().to_string(),
    })
}

/// One decoded file read outcome.
enum FileRead {
    Text(String),
    Binary,
    Oversized { size: u64 },
}

/// Load an explicitly named file: every skip condition becomes an error,
/// because the caller asked for exactly this file.
fn load_explicit_file(path: &Path, limits: &WalkLimits) -> Result<LoadedFile, InputError> {
    let display = path.display().to_string();
    let budget = limits
        .max_total_bytes
        .map(|limit| Budget { limit, used: 0 });
    match read_file(path, limits, budget)? {
        FileRead::Text(content) => Ok(LoadedFile {
            path: path.to_path_buf(),
            relative: None,
            display,
            content,
        }),
        FileRead::Binary => Err(InputError::ExplicitBinary { path: display }),
        FileRead::Oversized { size } => Err(InputError::ExplicitOversized {
            path: display,
            size,
            limit: limits.max_file_bytes,
        }),
    }
}

/// Walk `root` in sorted order under `limits`, skipping binary and oversized
/// files with a warning on stderr and a structured skip for the caller.
fn walk_directory(
    root: &Path,
    limits: &WalkLimits,
) -> Result<(Vec<LoadedFile>, Vec<SkippedCandidate>), InputError> {
    let mut candidates = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|error| InputError::List {
            path: dir.display().to_string(),
            detail: error.to_string(),
            kind: error.kind(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| InputError::List {
                path: dir.display().to_string(),
                detail: error.to_string(),
                kind: error.kind(),
            })?;
            let path = entry.path();
            // `symlink_metadata` never follows: a symlinked file or directory
            // is excluded, which keeps the walk deterministic and cycle-free.
            let file_type = fs::symlink_metadata(&path)
                .map_err(|error| InputError::Stat {
                    path: path.display().to_string(),
                    detail: error.to_string(),
                    kind: error.kind(),
                })?
                .file_type();
            if file_type.is_symlink() {
                continue;
            }
            // Only recurse into directories and include regular files.
            // FIFOs or devices can block on reads; sockets are not context files.
            if file_type.is_dir() {
                let child_depth = depth + 1;
                if child_depth > limits.max_depth {
                    return Err(InputError::MaxDepth {
                        path: path.display().to_string(),
                        depth: limits.max_depth,
                    });
                }
                stack.push((path, child_depth));
            } else if file_type.is_file() && matches_extension(&path, limits.extensions.as_deref())
            {
                if candidates.len() == limits.max_files {
                    return Err(InputError::MaxFiles {
                        limit: limits.max_files,
                    });
                }
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    let mut files = Vec::with_capacity(candidates.len());
    let mut skipped = Vec::new();
    let mut used: u64 = 0;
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
        let budget = limits.max_total_bytes.map(|limit| Budget { limit, used });
        match read_file(&path, limits, budget)? {
            FileRead::Text(content) => {
                used = used
                    .checked_add(content.len() as u64)
                    .ok_or(InputError::Overflow)?;
                files.push(LoadedFile {
                    path,
                    relative: Some(relative),
                    display,
                    content,
                });
            }
            FileRead::Binary => {
                skipped.push(SkippedCandidate {
                    display,
                    reason: SkipReason::Binary,
                    size: 0,
                    limit: limits.max_file_bytes,
                });
            }
            FileRead::Oversized { size } => {
                skipped.push(SkippedCandidate {
                    display,
                    reason: SkipReason::Oversized,
                    size,
                    limit: limits.max_file_bytes,
                });
            }
        }
    }
    if files.is_empty() {
        return Err(InputError::NoTextFiles {
            root: root.display().to_string(),
        });
    }
    Ok((files, skipped))
}

/// Read and classify one file under `limits`, stopping once the tighter of
/// the per-file cap and the remaining aggregate budget is crossed.
///
/// The metadata length stays a fast rejection, but the read itself also
/// enforces the cap, so a file that grows between the stat and the read can
/// never pass a truncated prefix to a detector. Precedence when both limits
/// are crossed: a file above the per-file cap is oversized even when the
/// aggregate budget is also crossed, a binary candidate stays a binary skip
/// without spending budget, and a tie counts as the per-file cap.
///
/// # Errors
///
/// Returns an error when the file cannot be read or stat, when it exceeds the
/// remaining aggregate budget, or when its bytes are not valid UTF-8:
/// undecoded content never passes through.
fn read_file(
    path: &Path,
    limits: &WalkLimits,
    budget: Option<Budget>,
) -> Result<FileRead, InputError> {
    let size = fs::metadata(path)
        .map_err(|error| InputError::Stat {
            path: path.display().to_string(),
            detail: error.to_string(),
            kind: error.kind(),
        })?
        .len();
    if size > limits.max_file_bytes {
        return Ok(FileRead::Oversized { size });
    }
    let file = fs::File::open(path).map_err(|error| read_error(path, &error))?;
    match read_limited(
        std::io::BufReader::new(file),
        limits.max_file_bytes,
        budget,
        path,
    )? {
        Bounded::Binary => Ok(FileRead::Binary),
        Bounded::Oversized { size } => Ok(FileRead::Oversized { size }),
        Bounded::Bytes(bytes) => {
            String::from_utf8(bytes)
                .map(FileRead::Text)
                .map_err(|_| InputError::InvalidUtf8 {
                    path: path.display().to_string(),
                })
        }
    }
}

/// A bounded read outcome.
pub(super) enum Bounded {
    /// The leading probe window contains a NUL byte.
    Binary,
    /// The file grew past the per-file `--max-file-bytes` cap; `size` is the
    /// bounded count of bytes read (cap plus one overflow byte).
    Oversized { size: u64 },
    /// Decoded bytes within the per-file cap and the remaining budget.
    Bytes(Vec<u8>),
}

/// Read one file without passing the per-file cap or the remaining aggregate
/// budget, using one bounded reader for both cases.
///
/// The leading probe window is limited by the per-file allowance plus one
/// overflow byte, so a small cap is enforced during the probe and a binary
/// candidate is still classified before the aggregate budget. A text document
/// is then read into the same buffer with at most one overflow byte past the
/// tighter limit; the overflow byte is discarded, never returned or decoded.
///
/// # Errors
///
/// Returns an error when the file cannot be read or exceeds the remaining
/// aggregate budget.
pub(super) fn read_limited(
    mut reader: impl Read,
    max_file_bytes: u64,
    budget: Option<Budget>,
    path: &Path,
) -> Result<Bounded, InputError> {
    // Overflow-safe: a `u64::MAX` cap cannot exceed cap + 1, so saturate.
    let probe_limit = (BINARY_PROBE_BYTES as u64).min(max_file_bytes.saturating_add(1));
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(probe_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| read_error(path, &error))?;
    if bytes.len() as u64 > max_file_bytes {
        return Ok(Bounded::Oversized {
            size: bytes.len() as u64,
        });
    }
    if is_binary(&bytes) {
        return Ok(Bounded::Binary);
    }
    let limit = match budget {
        Some(budget) => {
            let remaining = budget.remaining();
            if bytes.len() as u64 > remaining {
                return Err(budget.over(path));
            }
            remaining.min(max_file_bytes)
        }
        None => max_file_bytes,
    };
    let extra = limit.saturating_sub(bytes.len() as u64).saturating_add(1);
    reader
        .by_ref()
        .take(extra)
        .read_to_end(&mut bytes)
        .map_err(|error| read_error(path, &error))?;
    if bytes.len() as u64 > limit {
        if let Some(budget) = budget {
            if budget.remaining() < max_file_bytes {
                return Err(budget.over(path));
            }
        }
        return Ok(Bounded::Oversized {
            size: bytes.len() as u64,
        });
    }
    Ok(Bounded::Bytes(bytes))
}

/// Wrap a reader I/O failure as the path-aware read error.
fn read_error(path: &Path, error: &std::io::Error) -> InputError {
    InputError::Read {
        path: path.display().to_string(),
        detail: error.to_string(),
        kind: error.kind(),
    }
}

/// A leading NUL byte in the first [`BINARY_PROBE_BYTES`] marks a binary file.
pub(super) fn is_binary(bytes: &[u8]) -> bool {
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
