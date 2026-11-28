//! Entropy-based detector plugin: reports credential-shaped character runs
//! that no known pattern matches, as `generic_secret`.
//!
//! The regex detector reports only values matching a known credential shape,
//! so a secret in an unrecognized format passes through raw — the documented
//! "glued-only secret" residual risk. This detector scores Shannon entropy
//! over candidate runs and admits high-entropy, letter-and-digit mixes
//! through two deterministic paths:
//!
//! - a **context path** (run of at least [`MIN_LEN`] characters, entropy of at
//!   least [`CONTEXT_ENTROPY`] bits per character, and a credential keyword
//!   within [`CONTEXT_WINDOW`] bytes before the run), and
//! - a **standalone path** (run of at least [`STANDALONE_LEN`] characters,
//!   entropy of at least [`STANDALONE_ENTROPY`] bits per character, no
//!   keyword required).
//!
//! Pure-hex runs of 32, 40, or 64 characters — the UUID, SHA-1, and SHA-256
//! hash shapes common in code — are excluded from the standalone path only;
//! an explicit credential keyword still admits them through the context
//! path. Engine-issued placeholder tokens are never reported, so
//! re-sanitizing already-sanitized text leaves restorable mappings intact.
//! The reported kind `generic_secret` is a secret kind: every policy redacts
//! it, never pseudonymizes it.

use do_context_shield_plugin_api::{Detector, DetectorError, Entity, resolve_overlaps};

/// Minimum run length admitted by the context path.
pub const MIN_LEN: usize = 20;
/// Minimum entropy (bits per character) admitted by the context path.
pub const CONTEXT_ENTROPY: f64 = 3.5;
/// Bytes of input examined before a run for a credential keyword.
pub const CONTEXT_WINDOW: usize = 48;
/// Minimum run length admitted by the standalone path.
pub const STANDALONE_LEN: usize = 40;
/// Minimum entropy (bits per character) admitted by the standalone path.
pub const STANDALONE_ENTROPY: f64 = 4.7;
/// Entity kind reported for admitted runs; a secret kind under every policy.
pub const KIND: &str = "generic_secret";

/// Credential keywords that admit a candidate through the context path.
const KEYWORDS: [&str; 10] = [
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "credential",
    "auth",
    "bearer",
    "private",
];

/// Hex-only run lengths excluded from the standalone path (hash shapes).
const HASH_LENGTHS: [usize; 3] = [32, 40, 64];

/// Entropy detector: finds credential-shaped runs no pattern matches.
#[derive(Default)]
pub struct EntropyDetector;

impl Detector for EntropyDetector {
    fn detect(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let bytes = input.as_bytes();
        let mut entities = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if !candidate_byte(bytes[index]) {
                index += 1;
                continue;
            }
            let begin = index;
            while index < bytes.len() && candidate_byte(bytes[index]) {
                index += 1;
            }
            admit(input, bytes, begin, index, &mut entities);
        }
        Ok(resolve_overlaps(entities))
    }
}

/// Whether `byte` belongs to the candidate alphabet (base64, base32, hex,
/// and URL-safe credential shapes).
fn candidate_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// Admit the run `bytes[begin..end]` into `entities` when it passes either
/// admission path.
fn admit(input: &str, bytes: &[u8], begin: usize, end: usize, entities: &mut Vec<Entity>) {
    let len = end - begin;
    if len < MIN_LEN {
        return;
    }
    let Some(value) = input.get(begin..end) else {
        return;
    };
    if do_context_shield_plugin_api::is_placeholder_token(value) {
        return;
    }
    let run = &bytes[begin..end];
    let has_digit = run.iter().any(u8::is_ascii_digit);
    let has_letter = run.iter().any(u8::is_ascii_alphabetic);
    if !has_digit || !has_letter {
        return;
    }
    let entropy = shannon_entropy(run);
    let context = credential_keyword(input, begin);
    let standalone = len >= STANDALONE_LEN
        && entropy >= STANDALONE_ENTROPY
        && !(is_hex(run) && HASH_LENGTHS.contains(&len));
    let admitted = standalone || (context && entropy >= CONTEXT_ENTROPY);
    if !admitted {
        return;
    }
    entities.push(Entity {
        kind: KIND.to_owned(),
        start: begin,
        end,
        value: value.to_owned(),
        confidence: if context { 0.85 } else { 0.70 },
    });
}

/// Shannon entropy of `run` in bits per character.
fn shannon_entropy(run: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &byte in run {
        counts[usize::from(byte)] += 1;
    }
    let total = f64::from(u32::try_from(run.len()).unwrap_or(u32::MAX));
    let mut entropy = 0.0;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let probability = f64::from(u32::try_from(count).unwrap_or(u32::MAX)) / total;
        entropy -= probability * probability.log2();
    }
    entropy
}

/// Whether every byte of `run` is a hex digit.
fn is_hex(run: &[u8]) -> bool {
    run.iter().all(u8::is_ascii_hexdigit)
}

/// Whether a credential keyword appears in the [`CONTEXT_WINDOW`] bytes of
/// `input` before `begin`.
fn credential_keyword(input: &str, begin: usize) -> bool {
    let window_start = begin.saturating_sub(CONTEXT_WINDOW);
    let Some(window) = input.get(window_start..begin) else {
        return false;
    };
    let lowered = window.to_ascii_lowercase();
    KEYWORDS.iter().any(|keyword| lowered.contains(keyword))
}

#[cfg(test)]
mod tests;
