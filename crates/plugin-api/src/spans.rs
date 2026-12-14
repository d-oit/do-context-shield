//! Span hygiene shared by detectors and the pipeline.

use std::collections::BTreeMap;

use crate::Entity;

/// Resolve overlapping detector spans longest-span-wins.
///
/// Detectors may report overlapping candidates for the same text (a nested
/// kind, a loose shape swallowed by a wider one). The widest span wins: it is
/// kept and every span it overlaps is dropped, so a later span displaces a
/// shorter one it covers. Spans of equal length keep the order the detector
/// returned them in (the sort is stable and compares length only), which is
/// what lets a detector's specificity order decide equal-span ties — including
/// equal-length spans at different positions, which overlap each other.
/// The result is sorted by start and end and carries no overlapping spans.
///
/// A span whose `end` precedes its `start` counts as empty rather than
/// panicking; bounds and character-boundary validation stay with the caller.
///
/// Kept spans never overlap, so the next candidate only has to be compared
/// with the last kept span that starts before it ends: kept starts are sorted,
/// and every earlier kept span ends at or before the next kept start. A start
/// index therefore makes the whole pass `O(n log n)` instead of comparing each
/// candidate with every kept span. A reversed or empty span keeps the plain
/// scan, because it can be swallowed by a containing span and the index cannot
/// represent more than one kept span at the same start.
///
/// Below [`INDEX_THRESHOLD`] candidates the scan is faster than building the
/// index, so small detector results keep the plain path.
#[must_use]
pub fn resolve_overlaps(mut entities: Vec<Entity>) -> Vec<Entity> {
    entities.sort_by_key(|entity| std::cmp::Reverse(entity.end.saturating_sub(entity.start)));
    if entities.len() <= INDEX_THRESHOLD || entities.iter().any(|entity| entity.end <= entity.start)
    {
        return resolve_by_scan(entities);
    }
    let mut kept: BTreeMap<usize, Entity> = BTreeMap::new();
    for entity in entities {
        let overlaps = kept
            .range(..entity.end)
            .next_back()
            .is_some_and(|(_, saved)| entity.start < saved.end);
        if !overlaps {
            kept.insert(entity.start, entity);
        }
    }
    kept.into_values().collect()
}

/// Candidate count below which the pairwise scan beats the start index.
///
/// Measured with `cargo bench -p do-context-shield-benchmarks --bench pipeline
/// -- 'spans/'`: the index costs about 1.3 µs of setup, the scan costs about
/// 0.8 ns per comparison, and the two cross between 256 and 1,024 candidates.
const INDEX_THRESHOLD: usize = 256;

/// Longest-span-wins by comparing each candidate with every kept span.
///
/// This is the original rule, kept for input that carries a reversed or empty
/// span; it is also the test oracle for the indexed path.
fn resolve_by_scan(entities: Vec<Entity>) -> Vec<Entity> {
    let mut kept: Vec<Entity> = Vec::with_capacity(entities.len());
    for entity in entities {
        let overlaps = kept
            .iter()
            .any(|saved| entity.start < saved.end && saved.start < entity.end);
        if !overlaps {
            kept.push(entity);
        }
    }
    kept.sort_by_key(|entity| (entity.start, entity.end));
    kept
}

#[cfg(test)]
mod tests {
    use super::resolve_overlaps;
    use crate::Entity;

    fn entity(kind: &str, start: usize, end: usize) -> Entity {
        Entity {
            kind: kind.to_owned(),
            start,
            end,
            value: String::new(),
            confidence: 1.0,
        }
    }

    fn kinds(entities: &[Entity]) -> Vec<&str> {
        entities.iter().map(|entity| entity.kind.as_str()).collect()
    }

    #[test]
    fn touching_spans_do_not_overlap_in_either_direction() {
        // A candidate that starts where the kept span ends, and one that ends
        // where the kept span starts, are adjacent — both must survive the
        // overlap check (the boundary is exclusive on both sides).
        let after = resolve_overlaps(vec![entity("email", 0, 6), entity("api_key", 6, 10)]);
        assert_eq!(kinds(&after), ["email", "api_key"]);
        let before = resolve_overlaps(vec![entity("api_key", 5, 11), entity("email", 0, 5)]);
        assert_eq!(kinds(&before), ["email", "api_key"]);
    }

    #[test]
    fn a_later_span_displaces_a_shorter_one_it_covers() {
        let entities = resolve_overlaps(vec![entity("person", 0, 2), entity("api_key", 1, 12)]);
        assert_eq!(kinds(&entities), ["api_key"]);
    }

    #[test]
    fn a_nested_span_is_dropped() {
        let entities = resolve_overlaps(vec![entity("api_key", 0, 25), entity("phone", 9, 19)]);
        assert_eq!(kinds(&entities), ["api_key"]);
    }

    #[test]
    fn equal_length_ties_keep_the_reported_order() {
        let email_first = resolve_overlaps(vec![entity("email", 0, 17), entity("phone", 0, 17)]);
        assert_eq!(kinds(&email_first), ["email"]);
        let phone_first = resolve_overlaps(vec![entity("phone", 0, 17), entity("email", 0, 17)]);
        assert_eq!(kinds(&phone_first), ["phone"]);
    }

    #[test]
    fn equal_length_overlaps_keep_the_reported_order_not_the_leftmost() {
        // Same length, different positions, overlapping each other: the
        // detector's order decides (detector-regex relies on it for its SPECS
        // precedence, privacy-core and plugin-process for theirs), so the
        // reported-first span wins even when the other starts earlier.
        let later_first = resolve_overlaps(vec![entity("phone", 3, 8), entity("email", 0, 5)]);
        assert_eq!(kinds(&later_first), ["phone"]);
        let earlier_first = resolve_overlaps(vec![entity("email", 0, 5), entity("phone", 3, 8)]);
        assert_eq!(kinds(&earlier_first), ["email"]);
    }

    /// The original longest-span-wins scan, kept as the differential oracle
    /// for the indexed path.
    fn reference(mut entities: Vec<Entity>) -> Vec<Entity> {
        entities.sort_by_key(|entity| std::cmp::Reverse(entity.end.saturating_sub(entity.start)));
        let mut kept: Vec<Entity> = Vec::new();
        for entity in entities {
            let overlaps = kept
                .iter()
                .any(|saved| entity.start < saved.end && saved.start < entity.end);
            if !overlaps {
                kept.push(entity);
            }
        }
        kept.sort_by_key(|entity| (entity.start, entity.end));
        kept
    }

    fn signature(entities: &[Entity]) -> Vec<(usize, usize, &str)> {
        entities
            .iter()
            .map(|entity| (entity.start, entity.end, entity.kind.as_str()))
            .collect()
    }

    /// Deterministic pseudo-random value in `0..64`; no external RNG crate.
    fn lcg(state: &mut u64) -> usize {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from((*state >> 33) % 64).unwrap_or(0)
    }

    #[test]
    fn indexed_resolution_matches_the_reference_over_seeded_inputs() {
        for seed in 0..64u64 {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            for length in 0..24usize {
                let mut entities = Vec::with_capacity(length);
                for index in 0..length {
                    let start = lcg(&mut state);
                    let width = lcg(&mut state) / 8;
                    entities.push(entity(&format!("k{index}"), start, start + width));
                }
                assert_eq!(
                    signature(&resolve_overlaps(entities.clone())),
                    signature(&reference(entities)),
                    "seed {seed} length {length}"
                );
            }
        }
    }

    #[test]
    fn duplicate_spans_resolve_to_one_span() {
        let entities = vec![
            entity("email", 0, 17),
            entity("email", 0, 17),
            entity("email", 0, 17),
        ];
        assert_eq!(
            signature(&resolve_overlaps(entities.clone())),
            [(0usize, 17usize, "email")]
        );
        assert_eq!(
            signature(&resolve_overlaps(entities.clone())),
            signature(&reference(entities))
        );
    }

    #[test]
    fn reversed_and_empty_spans_match_the_reference_scan() {
        // A reversed span (10..5) is swallowed by a containing span, two
        // reversed spans never overlap, and a zero-length span is kept unless
        // a real span contains it. The indexed path must not hide this input.
        let mut state = 7u64;
        for length in 0..16usize {
            let mut entities = Vec::new();
            for index in 0..length {
                let start = lcg(&mut state);
                let end = match lcg(&mut state) % 3 {
                    0 => start.saturating_sub(3),
                    1 => start,
                    _ => start + lcg(&mut state) / 8,
                };
                entities.push(entity(&format!("d{index}"), start, end));
            }
            assert_eq!(
                signature(&resolve_overlaps(entities.clone())),
                signature(&reference(entities)),
                "length {length}"
            );
        }
        let swallowed = resolve_overlaps(vec![entity("person", 0, 20), entity("phone", 10, 5)]);
        assert_eq!(signature(&swallowed), [(0, 20, "person")]);
    }

    #[test]
    fn many_disjoint_spans_keep_every_span_in_order() {
        let entities: Vec<Entity> = (0..2_000)
            .rev()
            .map(|index| entity("email", index * 10, index * 10 + 5))
            .collect();
        let kept = resolve_overlaps(entities);
        assert_eq!(kept.len(), 2_000);
        assert_eq!((kept[0].start, kept[1_999].start), (0, 19_990));
    }

    #[test]
    fn disjoint_spans_survive_sorted_by_start() {
        let entities = resolve_overlaps(vec![entity("city", 10, 12), entity("name", 0, 2)]);
        assert_eq!(kinds(&entities), ["name", "city"]);
        assert_eq!((entities[0].start, entities[1].start), (0, 10));
    }
}
