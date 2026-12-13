//! Unit tests for the bounded walk and the aggregate byte budget.

use super::walk::{BINARY_PROBE_BYTES, Bounded, Budget, is_binary, load_path, read_limited};
use super::*;
use std::path::Path;

fn limits(max_files: usize, max_depth: usize, max_file_bytes: u64) -> WalkLimits {
    WalkLimits {
        max_depth,
        max_files,
        max_file_bytes,
        max_total_bytes: None,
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
        std::fs::write(root.join(name), "text").unwrap_or_else(|error| panic!("write: {error}"));
    }
    let error = match load_path(&root, &limits(2, 4, 4096)) {
        Err(error) => error.to_string(),
        Ok((_, _, kind)) => panic!("expected a file-count failure, walked {kind:?}"),
    };
    assert!(error.contains("--max-files"), "{error}");
}

/// A reader that records how many bytes it handed out.
struct CountingReader<'a> {
    inner: std::io::Cursor<&'a [u8]>,
    handed_out: &'a std::cell::Cell<usize>,
}

impl std::io::Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.handed_out.set(self.handed_out.get() + read);
        Ok(read)
    }
}

#[test]
fn budget_never_reads_past_the_probe_byte() {
    let payload = vec![b'a'; BINARY_PROBE_BYTES + 64];
    let handed_out = std::cell::Cell::new(0);
    let reader = CountingReader {
        inner: std::io::Cursor::new(&payload),
        handed_out: &handed_out,
    };
    let budget = Budget { limit: 10, used: 0 };
    let error = match read_limited(reader, budget, Path::new("big.txt")) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected an over-budget failure"),
    };
    assert!(error.contains("--max-total-bytes 10"), "{error}");
    // Only the fixed binary probe window was read; the rest never was.
    assert_eq!(handed_out.get(), BINARY_PROBE_BYTES);
}

#[test]
fn binary_candidate_is_classified_before_the_budget() {
    let payload = [0u8, 1, 2, 3, 4, 5];
    let handed_out = std::cell::Cell::new(0);
    let reader = CountingReader {
        inner: std::io::Cursor::new(&payload),
        handed_out: &handed_out,
    };
    let budget = Budget { limit: 1, used: 0 };
    match read_limited(reader, budget, Path::new("blob.bin")) {
        Ok(Bounded::Binary) => {}
        Ok(Bounded::Bytes(bytes)) => {
            panic!("expected a binary classification, got {}", bytes.len())
        }
        Err(error) => panic!("a skipped candidate must not fail the budget: {error}"),
    }
}

#[test]
fn budget_accepts_a_document_exactly_at_the_limit() {
    let payload = vec![b'a'; 10];
    let handed_out = std::cell::Cell::new(0);
    let reader = CountingReader {
        inner: std::io::Cursor::new(&payload),
        handed_out: &handed_out,
    };
    let budget = Budget { limit: 10, used: 0 };
    let bytes = match read_limited(reader, budget, Path::new("ok.txt")) {
        Ok(Bounded::Bytes(bytes)) => bytes,
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Err(error) => panic!("unexpected failure: {error}"),
    };
    assert_eq!(bytes.len(), 10);
    assert_eq!(handed_out.get(), 10);
}

/// A fresh temporary directory, removed when the handle drops.
fn tempdir() -> tempfile::TempDir {
    match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create a temp directory: {error}"),
    }
}
