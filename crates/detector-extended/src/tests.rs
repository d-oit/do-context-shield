//! Merge precedence, whole-region coverage, determinism, fail-closed.

use super::*;

fn entity(kind: &str, start: usize, end: usize, input: &str) -> Entity {
    Entity {
        kind: kind.to_owned(),
        start,
        end,
        value: input.get(start..end).unwrap_or_default().to_owned(),
        confidence: 0.9,
    }
}

/// Detector stub: returns a fixed list, or fails when asked to.
struct Stub {
    entities: Vec<Entity>,
    fails: bool,
}

impl Detector for Stub {
    fn detect(&self, _input: &str) -> Result<Vec<Entity>, DetectorError> {
        if self.fails {
            return Err(DetectorError::Message("stub component failed".to_owned()));
        }
        Ok(self.entities.clone())
    }
}

fn stub(entities: Vec<Entity>, fails: bool) -> Box<dyn Detector> {
    Box::new(Stub { entities, fails })
}

/// Preset over two stubs, so the merge rules are tested without the real
/// detectors' admission heuristics.
fn parts(structured: Vec<Entity>, entropy: Vec<Entity>) -> ExtendedDetector {
    ExtendedDetector::with_parts(stub(structured, false), stub(entropy, false))
}

fn spans(entities: &[Entity]) -> Vec<(&str, usize, usize)> {
    entities
        .iter()
        .map(|entity| (entity.kind.as_str(), entity.start, entity.end))
        .collect()
}

/// Mark every byte a span covers, so tests can assert whole-region coverage.
fn covered(entities: &[Entity], len: usize) -> Vec<bool> {
    let mut marks = vec![false; len];
    for entity in entities {
        for mark in &mut marks[entity.start..entity.end] {
            *mark = true;
        }
    }
    marks
}

#[test]
fn specific_secret_kind_keeps_an_exact_tie() {
    let input = "AKIAIOSFODNN7EXAMPLE";
    let detector = parts(
        vec![entity("api_key", 0, 20, input)],
        vec![entity(GENERIC_SECRET, 0, 20, input)],
    );
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert_eq!(spans(&entities), vec![("api_key", 0, 20)]);
}

#[test]
fn partial_overlap_covers_the_whole_region() {
    let input = "0123456789012345678901234567890";
    let detector = parts(
        vec![entity("api_key", 5, 15, input)],
        vec![entity(GENERIC_SECRET, 0, 20, input)],
    );
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert_eq!(
        spans(&entities),
        vec![
            (GENERIC_SECRET, 0, 5),
            ("api_key", 5, 15),
            (GENERIC_SECRET, 15, 20)
        ]
    );
    // No byte of the entropy candidate is left uncovered, and the specific
    // kind keeps its exact span.
    assert!(covered(&entities, 20).iter().all(|mark| *mark));
    assert!(entities.iter().all(|entity| is_secret_kind(&entity.kind)));
}

#[test]
fn secret_is_never_dropped_for_a_longer_personal_span() {
    let input = "jane@example.test ----------------------";
    let detector = parts(
        vec![entity("email", 0, 40, input)],
        vec![entity(GENERIC_SECRET, 10, 30, input)],
    );
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert_eq!(
        spans(&entities),
        vec![
            ("email", 0, 10),
            (GENERIC_SECRET, 10, 30),
            ("email", 30, 40)
        ]
    );
    // The secret region stays a secret region: it is not absorbed into the
    // pseudonymizable email span, so it can never become restorable.
    let secret: Vec<_> = entities
        .iter()
        .filter(|entity| entity.start < 30 && entity.end > 10)
        .collect();
    assert_eq!(secret.len(), 1);
    assert!(is_secret_kind(&secret[0].kind));
    assert!(covered(&entities, 40).iter().all(|mark| *mark));
}

#[test]
fn longer_span_wins_among_equal_rank_candidates() {
    let input = "abcdefghijklmnopqrst";
    let detector = parts(
        vec![
            entity("api_key", 0, 10, input),
            entity("api_key", 0, 20, input),
        ],
        Vec::new(),
    );
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert_eq!(spans(&entities), vec![("api_key", 0, 20)]);
}

#[test]
fn output_is_independent_of_component_order() {
    let input = "0123456789012345678901234567890";
    let structured = vec![entity("email", 8, 28, input)];
    let entropy = vec![entity(GENERIC_SECRET, 0, 16, input)];
    let first = match parts(structured.clone(), entropy.clone()).detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    let second = match parts(entropy, structured).detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert_eq!(spans(&first), spans(&second));
}

#[test]
fn zero_length_spans_are_ignored() {
    let input = "abc";
    let detector = parts(vec![entity("api_key", 1, 1, input)], Vec::new());
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert!(entities.is_empty());
}

#[test]
fn a_span_off_a_character_boundary_fails_closed() {
    let input = "é";
    let detector = parts(vec![entity("api_key", 0, 1, input)], Vec::new());
    match detector.detect(input) {
        Ok(entities) => panic!("expected a fail-closed error, got {entities:?}"),
        Err(error) => assert!(error.to_string().contains("character boundary"), "{error}"),
    }
}

#[test]
fn a_failing_structured_component_fails_the_call() {
    let detector = ExtendedDetector::with_parts(stub(Vec::new(), true), stub(Vec::new(), false));
    assert!(detector.detect("plain text").is_err());
}

#[test]
fn a_failing_entropy_component_fails_the_call() {
    let detector = ExtendedDetector::with_parts(stub(Vec::new(), false), stub(Vec::new(), true));
    let error = match detector.detect("plain text") {
        Ok(entities) => panic!("expected a fail-closed error, got {entities:?}"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("stub component failed"),
        "{error}"
    );
}

#[test]
fn the_preset_finds_structured_and_high_entropy_values() {
    let input = "Mail jane@example.test and SSN 123-45-6789; token \
                 Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io";
    let detector = ExtendedDetector::new();
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    let kinds: Vec<&str> = entities.iter().map(|entity| entity.kind.as_str()).collect();
    assert!(kinds.contains(&"email"), "{kinds:?}");
    assert!(kinds.contains(&"ssn"), "{kinds:?}");
    assert!(kinds.contains(&GENERIC_SECRET), "{kinds:?}");
    // Spans stay ordered and disjoint, so the pipeline can act on all of them.
    for pair in entities.windows(2) {
        assert!(pair[0].end <= pair[1].start, "{entities:?}");
    }
}

#[test]
fn a_placeholder_token_is_not_reported() {
    let input = "__DO_PRIVATE_EMAIL_1_0123456789abcdef__";
    let detector = ExtendedDetector::new();
    let entities = match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn plain_text_reports_nothing() {
    let detector = ExtendedDetector::new();
    let entities = match detector.detect("hello world, nothing to see here") {
        Ok(entities) => entities,
        Err(error) => panic!("detect failed: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}
