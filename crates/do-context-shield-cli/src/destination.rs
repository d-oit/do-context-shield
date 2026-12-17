//! Destination preflight and atomic commits for `sanitize --path`.
//!
//! Every target is resolved before the first document is transformed: a
//! destination that aliases a source file, overlaps the input tree, or maps two
//! documents to one file is rejected while no file has changed yet. Committed
//! content is staged in the target's directory and renamed into place, so a
//! failed write leaves the previous file intact and never leaves a partial one.

use crate::input::LoadedFile;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Where sanitized content is written.
#[derive(Clone, Copy)]
pub(crate) enum Destination<'a> {
    /// stdout; multiple documents are framed with numbered headers by default
    /// (or escaped file names with `--named-headers`).
    Stdout,
    /// One target file for an explicit file input.
    File(&'a Path),
    /// A target directory for a directory input; each document lands at
    /// `<target>/<native relative path>`.
    Dir(&'a Path),
    /// Rewrite each input file with its sanitized content.
    InPlace,
}

/// The resolved write target of one document.
#[derive(Clone, Debug)]
pub(crate) enum Target {
    /// Write to stdout; nothing is staged.
    Stdout,
    /// Rewrite the document's own path.
    InPlace,
    /// Replace this file atomically.
    File(PathBuf),
}

/// Name prefix of a staged file; never reused as a destination.
const STAGE_PREFIX: &str = ".do-context-shield-stage-";

/// Disambiguates staged names created by one process.
static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the write target of every document before any is transformed.
///
/// `source_root` is the `--path` directory of a walk; it is `None` for stdin
/// and for a single explicit file.
///
/// # Errors
///
/// Returns an error when the destination aliases a source file, overlaps the
/// input tree, exists but is not a directory, or maps two documents to the
/// same file. No file has been written when that error returns.
pub(crate) fn plan(
    files: &[LoadedFile],
    destination: Destination<'_>,
    source_root: Option<&Path>,
) -> Result<Vec<Target>, Box<dyn std::error::Error>> {
    match destination {
        Destination::Stdout => Ok(vec![Target::Stdout; files.len()]),
        Destination::InPlace => Ok(vec![Target::InPlace; files.len()]),
        Destination::File(target) => plan_file(files, target),
        Destination::Dir(root) => plan_dir(files, root, source_root),
    }
}

/// One explicit destination file for exactly one document.
fn plan_file(
    files: &[LoadedFile],
    target: &Path,
) -> Result<Vec<Target>, Box<dyn std::error::Error>> {
    if files.len() != 1 {
        return Err(format!(
            "--output names one file but {} documents were selected; pass --in-place or a directory destination",
            files.len()
        )
        .into());
    }
    let Some(file) = files.first() else {
        return Err("no input document was loaded".into());
    };
    if aliases(&absolute(&file.path)?, &absolute(target)?) {
        return Err(alias_error(target).into());
    }
    Ok(vec![Target::File(target.to_path_buf())])
}

/// A mirrored target inside `root` for each walked document.
fn plan_dir(
    files: &[LoadedFile],
    root: &Path,
    source_root: Option<&Path>,
) -> Result<Vec<Target>, Box<dyn std::error::Error>> {
    let root_absolute = absolute(root)?;
    if let Some(source) = source_root {
        let source_absolute = absolute(source)?;
        if root_absolute.starts_with(&source_absolute)
            || source_absolute.starts_with(&root_absolute)
        {
            return Err(format!(
                "--output {} overlaps the input tree {}; choose a destination outside it (--in-place rewrites sources)",
                root.display(),
                source.display()
            )
            .into());
        }
    }
    if root.exists() && !root.is_dir() {
        return Err(format!("--output {} is not a directory", root.display()).into());
    }
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut targets = Vec::with_capacity(files.len());
    for file in files {
        let Some(relative) = file.relative.as_deref() else {
            return Err(format!(
                "{} has no path relative to the walk root; refusing to guess a destination",
                file.display
            )
            .into());
        };
        let target = root.join(relative);
        let target_absolute = absolute(&target)?;
        if aliases(&absolute(&file.path)?, &target_absolute) {
            return Err(alias_error(&target).into());
        }
        if !seen.insert(target_absolute) {
            return Err(format!(
                "two documents map to the same destination {}; rename one of them",
                target.display()
            )
            .into());
        }
        targets.push(Target::File(target));
    }
    Ok(targets)
}

/// Write `content` to `target`, replacing it atomically where supported.
///
/// The content is staged in the target's directory, flushed and synced, then
/// renamed over the target. An existing target keeps its permissions, so an
/// `--in-place` rewrite preserves a restrictive mode; a new target file is
/// created owner-only (mode `0600` on Unix).
///
/// # Errors
///
/// Returns an error when staging, syncing, or the rename fails. On failure the
/// staged file is removed and the previous target stays unchanged.
pub(crate) fn commit(target: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    let directory = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let permissions = fs::metadata(target)
        .ok()
        .map(|metadata| metadata.permissions());
    let staged = stage(directory, content, permissions.as_ref())?;
    if let Err(error) = fs::rename(&staged, target) {
        let _ = fs::remove_file(&staged);
        return Err(format!("cannot write {}: {error}", target.display()).into());
    }
    Ok(())
}

/// Create, fill, flush, sync, and permission-match one staged file.
fn stage(
    directory: &Path,
    content: &str,
    permissions: Option<&fs::Permissions>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    for _ in 0..64 {
        let staged = directory.join(format!(
            "{STAGE_PREFIX}{}-{}",
            std::process::id(),
            STAGE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Never expose staged content wider than owner-only, even briefly.
            options.mode(0o600);
        }
        let mut file = match options.open(&staged) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("cannot stage {}: {error}", staged.display()).into());
            }
        };
        let written = file
            .write_all(content.as_bytes())
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&staged);
            return Err(format!("cannot write {}: {error}", staged.display()).into());
        }
        if let Some(permissions) = permissions {
            if let Err(error) = fs::set_permissions(&staged, permissions.clone()) {
                let _ = fs::remove_file(&staged);
                return Err(
                    format!("cannot set permissions on {}: {error}", staged.display()).into(),
                );
            }
        }
        return Ok(staged);
    }
    Err(format!(
        "cannot stage a file in {}: no free name after 64 attempts",
        directory.display()
    )
    .into())
}

/// The diagnostic for a destination that names its own source.
fn alias_error(target: &Path) -> String {
    format!(
        "--output {} is the input file itself; pass --in-place to rewrite the source, or choose another destination",
        target.display()
    )
}

/// Whether two absolute paths name the same file, including a hard link.
fn aliases(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (identity(left), identity(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// A filesystem identity for `path`, when it exists.
#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// A filesystem identity for `path`, when it exists.
///
/// Windows has no portable inode pair; a canonical path still catches aliases
/// that differ only in spelling or `..` segments.
#[cfg(not(unix))]
fn identity(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok()
}

/// `path` as an absolute path with `.` and `..` removed.
///
/// An existing path is canonicalized, so symlinked ancestors are resolved
/// (`/var` versus `/private/var` on macOS, a short 8.3 name on Windows). A
/// missing path resolves its deepest existing ancestor the same way and joins
/// the remaining names unchanged.
///
/// # Errors
///
/// Returns an error when the current directory cannot be read.
fn absolute(path: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor = joined.as_path();
    let mut missing: Vec<&OsStr> = Vec::new();
    while let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name()) {
        if let Ok(mut resolved) = fs::canonicalize(ancestor) {
            for name in missing.iter().rev() {
                resolved.push(name);
            }
            return Ok(fold(&resolved));
        }
        missing.push(name);
        ancestor = parent;
    }
    Ok(fold(&joined))
}

/// Remove `.` components and apply `..` lexically; no filesystem access.
fn fold(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}
