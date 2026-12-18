//! File and directory input flags shared by `sanitize` and `inspect`.

use clap::Args;
use std::path::PathBuf;

/// Input file or directory selection replacing stdin.
#[derive(Args, Default, Clone)]
pub(crate) struct PathInputArgs {
    /// Sanitize or inspect this file or directory instead of stdin.
    ///
    /// A directory walk is deterministic (sorted paths), includes hidden
    /// files, and never follows symlinks. It fails closed at its bounds:
    /// binary and oversized files are skipped with a warning, but undecodable
    /// content, a tree deeper than `--max-depth`, or more than `--max-files`
    /// matching files abort the command.
    #[arg(long, value_name = "PATH")]
    pub(crate) path: Option<PathBuf>,
    /// Maximum depth below `--path` for a directory walk; exceeding it fails
    /// the command instead of silently scanning a truncated tree.
    #[arg(long, value_name = "DEPTH", default_value_t = 8, requires = "path")]
    pub(crate) max_depth: usize,
    /// Maximum number of matching files in a directory walk; exceeding it
    /// fails the command instead of silently scanning a subset.
    #[arg(long, value_name = "COUNT", default_value_t = 512, requires = "path")]
    pub(crate) max_files: usize,
    /// Per-file size cap in bytes; larger files are skipped with a warning in
    /// directory mode and fail in single-file mode. The cap is enforced on
    /// the bytes actually read (the binary probe is limited by the cap plus
    /// one overflow byte), so a file that grows during the read is still
    /// oversized. When both this cap and the remaining `--max-total-bytes`
    /// budget are crossed, this cap takes precedence; a tie counts as
    /// oversized.
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = 1_048_576,
        requires = "path"
    )]
    pub(crate) max_file_bytes: u64,
    /// Total decoded-text budget in bytes for this call (stdin or every
    /// `--path` document). Exceeding it aborts the whole call before any write
    /// and before a detector sees a truncated prefix; skipped binary and
    /// oversized candidates do not count. Unbounded by default. This bounds
    /// input text, not total process memory (MCP frames keep their own limit).
    #[arg(long, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) max_total_bytes: Option<u64>,
    /// Comma-separated extensions to include in a directory walk (e.g.
    /// `txt,log,md`); the default is every non-binary file.
    #[arg(long, value_name = "EXT", value_delimiter = ',', requires = "path")]
    pub(crate) ext: Vec<String>,
}

/// Output and report modes for `sanitize` over `--path` input.
#[derive(Args, Default, Clone)]
pub(crate) struct PathOutputArgs {
    /// Write sanitized content here instead of stdout: one file for a file
    /// input, a mirrored tree for a directory input. Sources stay untouched.
    #[arg(
        long,
        value_name = "PATH",
        requires = "path",
        conflicts_with_all = ["in_place", "check"]
    )]
    pub(crate) output: Option<PathBuf>,
    /// Rewrite every input file in place with its sanitized content.
    /// Restoration stays possible within the session scope.
    #[arg(long, requires = "path", conflicts_with = "check")]
    pub(crate) in_place: bool,
    /// Report per-file findings (categories and counts, never values) with
    /// the shared `coverage` object and `skipped` entries (stable ids and
    /// reasons, never values), without sanitizing, writing, or storing any
    /// vault mapping. Skipped candidates stay a warning-only condition; use
    /// `verify --path` for a gate that fails closed on incomplete coverage.
    #[arg(long, requires = "path")]
    pub(crate) check: bool,
    /// Frame multi-file stdout headers with the file name instead of a
    /// document number. File names can contain personal data; control
    /// characters are escaped so a name cannot add a header line. Mirrored
    /// `--output` paths are native and unaffected.
    #[arg(
        long,
        requires = "path",
        conflicts_with_all = ["output", "in_place", "check"]
    )]
    pub(crate) named_headers: bool,
}
