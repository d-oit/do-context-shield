//! Extended detector preset: structured identifiers, encoded forms of them,
//! and unfamiliar high-entropy credentials in one pass.
//!
//! The documented detector stack selects one detector per session. A caller who
//! wants structured identifiers (`detector-regex`), single-level encoded forms
//! (`detector-decode`), and high-entropy credential shapes
//! (`detector-entropy`) otherwise coordinates several passes. This preset
//! composes them without a model, a process plugin, or new configuration:
//!
//! 1. `detector-decode` runs once over the input: its raw regex spans are
//!    authoritative, and encoded runs are decoded a single level. So the raw
//!    regex scan happens exactly once, and decoding never recurses.
//! 2. `detector-entropy` runs once over the same original text.
//! 3. Both lists merge by a fixed precedence: secrets before personal data, a
//!    specific secret kind before [`GENERIC_SECRET`], longer spans first, then
//!    earlier position, then kind name. A lower-ranked candidate is split
//!    around the spans a higher-ranked one already claimed, so the union of the
//!    kept spans still covers every byte of every candidate: an overlapping
//!    secret and personal span leave no tail raw, and no secret region is
//!    dropped or narrowed. An exact tie therefore keeps the specific secret
//!    kind, and the merged list is sorted by position with no overlapping spans.
//!
//! Either component failing fails the call closed: a preset that silently
//! degraded to the surviving half would shrink coverage below what the caller
//! selected.
//!
//! The preset raises the false-positive risk for generated identifiers: the
//! entropy half reports any high-entropy letter-and-digit run that passes its
//! deterministic admission paths, so a random id can be reported as
//! [`GENERIC_SECRET`] and redacted. The default stays `regex`.

use do_context_shield_detector_decode::DecodeDetector;
use do_context_shield_detector_entropy::EntropyDetector;
use do_context_shield_detector_regex::RegexDetector;
use do_context_shield_plugin_api::{Detector, DetectorError, Entity, is_secret_kind};
use std::cmp::Reverse;
use std::collections::BTreeMap;

/// Entity kind reported for admitted high-entropy runs; a secret kind under
/// every policy, so it is redacted and never restorable.
pub const GENERIC_SECRET: &str = do_context_shield_detector_entropy::KIND;

/// Structured identifiers plus encoded forms (`structured`), and high-entropy
/// credential shapes (`entropy`), merged by [`detect`](Detector::detect).
pub struct ExtendedDetector {
    structured: Box<dyn Detector>,
    entropy: Box<dyn Detector>,
}

impl ExtendedDetector {
    /// The documented preset: decode-with-regex once, entropy once.
    #[must_use]
    pub fn new() -> Self {
        Self {
            structured: Box::new(DecodeDetector::new(Box::new(RegexDetector))),
            entropy: Box::new(EntropyDetector),
        }
    }

    /// Compose two components explicitly; the merge rules stay the same.
    #[must_use]
    pub fn with_parts(structured: Box<dyn Detector>, entropy: Box<dyn Detector>) -> Self {
        Self {
            structured,
            entropy,
        }
    }
}

impl Default for ExtendedDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for ExtendedDetector {
    /// Detect with both components and merge by precedence.
    ///
    /// # Errors
    ///
    /// Returns the failing component's error, or a message when a component
    /// reports a span that splits a UTF-8 character.
    fn detect(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let mut candidates = self.structured.detect(input)?;
        candidates.extend(self.entropy.detect(input)?);
        merge(candidates, input)
    }
}

/// Merge candidate spans by the documented precedence, keeping every covered
/// byte: a lower-ranked span is split around the spans kept before it.
///
/// Kept spans stay sorted by start and never overlap, so each candidate only
/// looks at the kept spans it can touch (binary search plus the few intersecting
/// neighbours) instead of the whole list. A naive scan would be quadratic in
/// the entity count, which dominated the cost on large inputs.
///
/// # Errors
///
/// Returns an error when a kept sub-span does not fall on character
/// boundaries. The message never echoes input text.
fn merge(mut candidates: Vec<Entity>, input: &str) -> Result<Vec<Entity>, DetectorError> {
    // `sort_by_cached_key` builds the precedence key once per candidate: the
    // kind-based part (`is_secret_kind`) is a set of substring scans, and
    // recomputing it per comparison dominated the cost at large entity counts.
    candidates.sort_by_cached_key(rank);
    let mut kept: BTreeMap<usize, Entity> = BTreeMap::new();
    for candidate in candidates {
        if candidate.end <= candidate.start {
            continue;
        }
        let pieces = free_ranges(candidate.start, candidate.end, &kept);
        if pieces == [(candidate.start, candidate.end)]
            && input.get(candidate.start..candidate.end).is_some()
        {
            // Uncontested span on character boundaries: keep it as it arrived.
            // The boundary check still runs, so a component reporting a span
            // that splits a character fails closed instead of slipping through.
            kept.insert(candidate.start, candidate);
            continue;
        }
        for (start, end) in pieces {
            let Some(value) = input.get(start..end) else {
                return Err(DetectorError::Message(
                    "extended detector reported a span that is not on a character boundary"
                        .to_owned(),
                ));
            };
            kept.insert(
                start,
                Entity {
                    kind: candidate.kind.clone(),
                    start,
                    end,
                    value: value.to_owned(),
                    confidence: candidate.confidence,
                },
            );
        }
    }
    Ok(kept.into_values().collect())
}

/// Precedence key: secrets before personal data, a specific secret kind before
/// [`GENERIC_SECRET`], longer spans first, then earlier position, then kind
/// name (so two components cannot make the output depend on their call order).
fn rank(entity: &Entity) -> (bool, bool, Reverse<usize>, usize, String) {
    (
        !is_secret_kind(&entity.kind),
        entity.kind == GENERIC_SECRET,
        Reverse(entity.end.saturating_sub(entity.start)),
        entity.start,
        entity.kind.clone(),
    )
}

/// The parts of `start..end` that no kept span covers.
///
/// Kept spans are keyed by start and never overlap, so the intersecting ones
/// form one contiguous key range. A map keeps each insertion logarithmic: an
/// ordered vector would memmove the tail per insert and go quadratic on the
/// entity counts a large input produces.
fn free_ranges(start: usize, end: usize, kept: &BTreeMap<usize, Entity>) -> Vec<(usize, usize)> {
    let mut pieces = Vec::new();
    let mut cursor = start;
    if let Some((_, span)) = kept.range(..start).next_back() {
        cursor = cursor.max(span.end.min(end));
    }
    for (_, span) in kept.range(start..end) {
        if span.start > cursor {
            pieces.push((cursor, span.start));
        }
        cursor = cursor.max(span.end);
        if cursor >= end {
            break;
        }
    }
    if cursor < end {
        pieces.push((cursor, end));
    }
    pieces
}

#[cfg(test)]
mod tests;
