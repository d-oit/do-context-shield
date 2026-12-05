//! Decode-then-detect detector: runs a wrapped detector over the raw input
//! and over single-level decodes (hex, Base64, percent) of encoded runs,
//! mapping decoded findings back to the original encoded spans.
//!
//! The wrapped detector only reports values matching a known shape, so a
//! credential that reaches the context already encoded can pass through
//! untouched. This wrapper detects selected single-level encodings of known
//! sensitive-value patterns; it does not interpret or neutralize instructions,
//! prompt injection, or jailbreaks (see `docs/owasp-llm-2026.md`).
//! 1. raw detections from the wrapped detector are authoritative and pass
//!    through unchanged;
//! 2. encoded candidate runs (hex, Base64 in the standard and URL-safe
//!    alphabets, percent-encoding) that overlap no raw span and are no
//!    engine-issued placeholder tokens are decoded a single level;
//! 3. the wrapped detector runs over the decoded view, and any finding is
//!    mapped back to the original encoded span — keeping the decoded finding's
//!    kind, the original span's value, and the decoded confidence discounted
//!    by 10%.
//!
//! Decodes that are shorter than [`MIN_DECODED_LEN`] bytes or not mostly
//! printable UTF-8 never reach the wrapped detector, and one decode level per
//! region bounds the work: decodes are never applied recursively.

use do_context_shield_plugin_api::{Detector, DetectorError, Entity, resolve_overlaps};

/// Minimum candidate run length admitted for decoding.
pub const MIN_RUN_LEN: usize = 16;
/// Minimum decoded byte length admitted to the wrapped detector.
pub const MIN_DECODED_LEN: usize = 6;
/// Maximum share of non-printable characters in an admitted decode.
pub const MAX_NONPRINTABLE_SHARE: f64 = 0.2;
/// Confidence discount applied to findings mapped from a decoded view.
pub const DECODE_CONFIDENCE_FACTOR: f32 = 0.9;

/// Decode-then-detect wrapper over any [`Detector`].
pub struct DecodeDetector {
    inner: Box<dyn Detector>,
}

impl DecodeDetector {
    /// Wrap `inner`: its raw detections stay authoritative, and its findings
    /// over decoded candidate runs map back to the original encoded spans.
    #[must_use]
    pub fn new(inner: Box<dyn Detector>) -> Self {
        Self { inner }
    }
}

impl Detector for DecodeDetector {
    fn detect(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let mut entities = self.inner.detect(input)?;
        let raw_len = entities.len();
        let bytes = input.as_bytes();
        for (begin, end) in encoded_candidates(bytes, input) {
            if entities[..raw_len]
                .iter()
                .any(|raw| raw.start < end && begin < raw.end)
            {
                continue;
            }
            let Some(decoded) = decode_once(&bytes[begin..end]) else {
                continue;
            };
            if decoded.len() < MIN_DECODED_LEN || !mostly_printable(&decoded) {
                continue;
            }
            let Ok(view) = std::str::from_utf8(&decoded) else {
                continue;
            };
            let Ok(findings) = self.inner.detect(view) else {
                continue;
            };
            if let Some(best) = findings.iter().max_by(|a, b| {
                a.confidence
                    .partial_cmp(&b.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            }) {
                entities.push(Entity {
                    kind: best.kind.clone(),
                    start: begin,
                    end,
                    value: input[begin..end].to_owned(),
                    confidence: best.confidence * DECODE_CONFIDENCE_FACTOR,
                });
            }
        }
        Ok(resolve_overlaps(entities))
    }
}

/// Byte spans of encoded candidate runs: contiguous alphanumeric/`+`, `/`,
/// `=`, `-`, `_` runs of at least [`MIN_RUN_LEN`] bytes, plus percent-encoded
/// runs with at least three `%XX` escapes.
fn encoded_candidates(bytes: &[u8], input: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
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
        if index - begin >= MIN_RUN_LEN {
            let value = &input[begin..index];
            if !do_context_shield_plugin_api::is_placeholder_token(value) {
                spans.push((begin, index));
            }
        }
    }
    let mut index = 0;
    while index < bytes.len() {
        if !percent_byte(bytes[index]) {
            index += 1;
            continue;
        }
        let begin = index;
        let mut escapes = 0;
        while index < bytes.len() && percent_byte(bytes[index]) {
            if index + 2 < bytes.len() + 1
                && bytes[index] == b'%'
                && index + 2 < bytes.len()
                && bytes[index + 1].is_ascii_hexdigit()
                && bytes[index + 2].is_ascii_hexdigit()
            {
                escapes += 1;
                index += 3;
            } else {
                index += 1;
            }
        }
        if index - begin >= MIN_RUN_LEN && escapes >= 3 {
            spans.push((begin, index));
        }
    }
    spans
}

/// Whether `byte` belongs to the hex/Base64 candidate alphabet.
fn candidate_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// Whether `byte` belongs to a percent-encoded run.
fn percent_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'%' | b'.' | b'-' | b'_' | b'~')
}

/// One decode level over a candidate run: hex first, then Base64 (standard
/// or URL-safe alphabet, chosen by content), then percent-encoding.
fn decode_once(run: &[u8]) -> Option<Vec<u8>> {
    if run.len() >= MIN_RUN_LEN && run.len() % 2 == 0 && run.iter().all(u8::is_ascii_hexdigit) {
        if let Some(decoded) = decode_hex(run) {
            return Some(decoded);
        }
    }
    if let Some(decoded) = decode_base64(run) {
        return Some(decoded);
    }
    let mut percent_runs = 0;
    for &byte in run {
        if byte == b'%' {
            percent_runs += 1;
        }
    }
    if percent_runs >= 3 {
        return Some(percent_decode(run));
    }
    None
}

/// Hex decode of an even-length run of hex digits.
fn decode_hex(run: &[u8]) -> Option<Vec<u8>> {
    if run.len() % 2 != 0 {
        return None;
    }
    let mut decoded = Vec::with_capacity(run.len() / 2);
    for pair in run.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        decoded.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(decoded)
}

/// Base64 decode over the standard and URL-safe alphabets, chosen by content:
/// `-` or `_` selects the URL-safe mapping. Padding is optional but must sit
/// at the end, and lengths congruent to 1 mod 4 are rejected.
fn decode_base64(run: &[u8]) -> Option<Vec<u8>> {
    let url_safe = run.contains(&b'-') || run.contains(&b'_');
    let trim = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return None,
        }
        .into()
    };
    let mut body = run;
    let mut padding = 0;
    while body.last() == Some(&b'=') {
        padding += 1;
        body = &body[..body.len() - 1];
        if padding > 2 {
            return None;
        }
    }
    if run.contains(&b'=') && padding == 0 {
        return None;
    }
    let data_len = body.len();
    if data_len < MIN_RUN_LEN || data_len % 4 == 1 {
        return None;
    }
    if run.contains(&b'=') && padding == 0 {
        return None;
    }
    let mut decoded = Vec::with_capacity(data_len * 3 / 4);
    for chunk in body.chunks(4) {
        let mut buffer = [0u32; 4];
        for (slot, byte) in buffer.iter_mut().zip(chunk) {
            *slot = trim(*byte)?;
        }
        let tail = chunk.len();
        decoded.push(u8::try_from(buffer[0] << 2 | buffer[1] >> 4).ok()?);
        if tail > 2 {
            decoded.push(u8::try_from((buffer[1] & 0xF) << 4 | buffer[2] >> 2).ok()?);
        }
        if tail > 3 {
            decoded.push(u8::try_from((buffer[2] & 0x3) << 6 | buffer[3]).ok()?);
        }
    }
    Some(decoded)
}

/// Percent decode: every `%XX` becomes its byte, everything else passes
/// through unchanged.
fn percent_decode(run: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(run.len());
    let mut index = 0;
    while index < run.len() {
        if run[index] == b'%'
            && index + 2 < run.len()
            && run[index + 1].is_ascii_hexdigit()
            && run[index + 2].is_ascii_hexdigit()
        {
            let high = (run[index + 1] as char).to_digit(16).unwrap_or(0);
            let low = (run[index + 2] as char).to_digit(16).unwrap_or(0);
            decoded.push(u8::try_from(high * 16 + low).unwrap_or(0));
            index += 3;
        } else {
            decoded.push(run[index]);
            index += 1;
        }
    }
    decoded
}

/// Whether `decoded` is valid UTF-8 with at most [`MAX_NONPRINTABLE_SHARE`]
/// non-printable characters (tab, newline, and carriage return count as
/// printable).
fn mostly_printable(decoded: &[u8]) -> bool {
    let Ok(view) = std::str::from_utf8(decoded) else {
        return false;
    };
    let nonprintable = f64::from(
        u32::try_from(
            view.chars()
                .filter(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
                .count(),
        )
        .unwrap_or(u32::MAX),
    );
    let total = f64::from(u32::try_from(view.chars().count()).unwrap_or(u32::MAX));
    total > 0.0 && nonprintable / total <= MAX_NONPRINTABLE_SHARE
}

#[cfg(test)]
mod tests;
