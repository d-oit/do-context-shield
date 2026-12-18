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
    handed_out: std::rc::Rc<std::cell::Cell<usize>>,
}

impl std::io::Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.handed_out.set(self.handed_out.get() + read);
        Ok(read)
    }
}

/// A counting reader over `payload` plus a handle to its counter.
fn counted_reader(payload: &[u8]) -> (CountingReader<'_>, std::rc::Rc<std::cell::Cell<usize>>) {
    let handed_out = std::rc::Rc::new(std::cell::Cell::new(0));
    (
        CountingReader {
            inner: std::io::Cursor::new(payload),
            handed_out: std::rc::Rc::clone(&handed_out),
        },
        handed_out,
    )
}

#[test]
fn budget_never_reads_past_the_probe_byte() {
    let payload = vec![b'a'; BINARY_PROBE_BYTES + 64];
    let (reader, handed_out) = counted_reader(&payload);
    let budget = Budget { limit: 10, used: 0 };
    let error = match read_limited(reader, u64::MAX, Some(budget), Path::new("big.txt")) {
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
    let (reader, _handed_out) = counted_reader(&payload);
    let budget = Budget { limit: 1, used: 0 };
    match read_limited(reader, 4096, Some(budget), Path::new("blob.bin")) {
        Ok(Bounded::Binary) => {}
        Ok(Bounded::Bytes(bytes)) => {
            panic!("expected a binary classification, got {}", bytes.len())
        }
        Ok(Bounded::Oversized { size }) => {
            panic!("expected a binary classification, got oversized {size}")
        }
        Err(error) => panic!("a skipped candidate must not fail the budget: {error}"),
    }
}

#[test]
fn budget_accepts_a_document_exactly_at_the_limit() {
    let payload = vec![b'a'; 10];
    let (reader, handed_out) = counted_reader(&payload);
    let budget = Budget { limit: 10, used: 0 };
    let bytes = match read_limited(reader, 4096, Some(budget), Path::new("ok.txt")) {
        Ok(Bounded::Bytes(bytes)) => bytes,
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Ok(Bounded::Oversized { size }) => panic!("plain text classified as oversized {size}"),
        Err(error) => panic!("unexpected failure: {error}"),
    };
    assert_eq!(bytes.len(), 10);
    assert_eq!(handed_out.get(), 10);
}

#[test]
fn cap_is_enforced_on_the_bytes_actually_read_without_a_budget() {
    let payload = vec![b'a'; 4096];
    let (reader, handed_out) = counted_reader(&payload);
    match read_limited(reader, 16, None, Path::new("growing.txt")) {
        Ok(Bounded::Oversized { size }) => assert_eq!(size, 17),
        Ok(Bounded::Bytes(bytes)) => panic!("expected oversized, got {} bytes", bytes.len()),
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Err(error) => panic!("unexpected failure: {error}"),
    }
    assert_eq!(handed_out.get(), 17);
}

#[test]
fn cap_accepts_a_document_exactly_at_the_limit_and_rejects_one_more() {
    let exact = vec![b'a'; 16];
    let (reader, handed_out) = counted_reader(&exact);
    let bytes = match read_limited(reader, 16, None, Path::new("exact.txt")) {
        Ok(Bounded::Bytes(bytes)) => bytes,
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Ok(Bounded::Oversized { size }) => panic!("exact cap classified as oversized {size}"),
        Err(error) => panic!("unexpected failure: {error}"),
    };
    assert_eq!(bytes.len(), 16);
    assert_eq!(handed_out.get(), 16);
    let plus_one = vec![b'a'; 17];
    let (reader, handed_out) = counted_reader(&plus_one);
    match read_limited(reader, 16, None, Path::new("plus_one.txt")) {
        Ok(Bounded::Oversized { size }) => assert_eq!(size, 17),
        Ok(Bounded::Bytes(_)) => panic!("cap plus one accepted"),
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Err(error) => panic!("unexpected failure: {error}"),
    }
    assert_eq!(handed_out.get(), 17);
}

#[test]
fn cap_smaller_than_the_binary_probe_limits_the_probe() {
    let (reader, handed_out) = counted_reader(b"abcdef");
    match read_limited(reader, 4, None, Path::new("tiny.txt")) {
        Ok(Bounded::Oversized { size }) => assert_eq!(size, 5),
        Ok(Bounded::Bytes(_)) => panic!("cap not enforced during the probe"),
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Err(error) => panic!("unexpected failure: {error}"),
    }
    assert_eq!(handed_out.get(), 5);
}

#[test]
fn maximum_u64_cap_does_not_allocate_from_the_configured_limit() {
    let (reader, handed_out) = counted_reader(b"plain text");
    let bytes = match read_limited(reader, u64::MAX, None, Path::new("ok.txt")) {
        Ok(Bounded::Bytes(bytes)) => bytes,
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Ok(Bounded::Oversized { size }) => panic!("u64::MAX cap rejected {size} bytes"),
        Err(error) => panic!("unexpected failure: {error}"),
    };
    assert_eq!(bytes.len(), 10);
    assert_eq!(handed_out.get(), 10);
}

#[test]
fn tighter_aggregate_budget_fails_after_the_fixed_probe_window() {
    let payload = vec![b'a'; 10_000];
    let (reader, handed_out) = counted_reader(&payload);
    let budget = Budget { limit: 10, used: 0 };
    let error = match read_limited(reader, 12_000, Some(budget), Path::new("big.txt")) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected an over-budget failure"),
    };
    assert!(error.contains("--max-total-bytes 10"), "{error}");
    assert_eq!(handed_out.get(), BINARY_PROBE_BYTES);
}

#[test]
fn cap_takes_precedence_when_both_limits_are_crossed() {
    let payload = vec![b'a'; 64];
    // A smaller per-file cap than the remaining budget is oversized.
    let (reader, handed_out) = counted_reader(&payload);
    match read_limited(
        reader,
        10,
        Some(Budget { limit: 5, used: 0 }),
        Path::new("a.txt"),
    ) {
        Ok(Bounded::Oversized { size }) => assert_eq!(size, 11),
        Ok(Bounded::Bytes(_)) => panic!("cap precedence lost"),
        Ok(Bounded::Binary) => panic!("plain text classified as binary"),
        Err(error) => panic!("budget beat the per-file cap: {error}"),
    }
    assert_eq!(handed_out.get(), 11);
    // A tie counts as the per-file cap.
    let (reader, _) = counted_reader(&payload);
    match read_limited(
        reader,
        10,
        Some(Budget { limit: 10, used: 0 }),
        Path::new("b.txt"),
    ) {
        Ok(Bounded::Oversized { size }) => assert_eq!(size, 11),
        Ok(_) => panic!("tie not classified as oversized"),
        Err(error) => panic!("tie classified as a budget failure: {error}"),
    }
    // A larger per-file cap leaves the budget in charge once the probe fits.
    let small = vec![b'a'; 50];
    let (reader, _) = counted_reader(&small);
    let error = match read_limited(
        reader,
        100,
        Some(Budget { limit: 10, used: 0 }),
        Path::new("c.txt"),
    ) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected the aggregate budget to fail"),
    };
    assert!(error.contains("--max-total-bytes 10"), "{error}");
}

/// A fresh temporary directory, removed when the handle drops.
fn tempdir() -> tempfile::TempDir {
    match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create a temp directory: {error}"),
    }
}
