//! Adversarial detector corpus: synthetic sensitive-value patterns, per-mode
//! catch rates, and CI gates on deterministic findings. It covers selected
//! obfuscation cases; it does not evaluate prompt-injection defenses or model
//! behavior.
//!
//! The corpus (`quality/adversarial/v1.json`) holds synthetic attack samples:
//! split payloads, glued-only credentials, encoding evasion (Base64/hex/
//! percent), Unicode obfuscation, placeholder forgery, and multilingual
//! controls. Every case declares, per deterministic detector mode, the expected
//! outcome at its attack span: the entity kind a working defense must catch,
//! or `null` when no finding may overlap the span. `gate_modes` selects the
//! modes a regression in that expectation fails CI for; ungated cases
//! (documented gaps such as split payloads) still feed the catch-rate report.
//!
//! The printed report carries case IDs, categories, spans, and rates only —
//! never case text or entity values.

use do_context_shield_plugin_api::Detector;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// One corpus case: text, attack span, per-mode expectations, and gates.
#[derive(Deserialize)]
struct Case {
    id: String,
    category: String,
    text: String,
    attack: Attack,
    expected: BTreeMap<String, Option<String>>,
    gate_modes: Vec<String>,
}

/// The attack span in Unicode-scalar offsets, validated against `surface`.
#[derive(Deserialize)]
struct Attack {
    surface: String,
    start_char: usize,
    end_char: usize,
}

/// The corpus file contract.
#[derive(Deserialize)]
struct Corpus {
    schema_version: u32,
    revision: String,
    #[serde(default)]
    modes: Vec<String>,
    cases: Vec<Case>,
}

/// Byte offsets of the scalar span `start_char..end_char` in `text`.
fn byte_span(text: &str, start_char: usize, end_char: usize) -> Option<(usize, usize)> {
    let mut start = None;
    let mut end = None;
    for (index, (offset, _)) in text.char_indices().enumerate() {
        if index == start_char {
            start = Some(offset);
        }
        if index == end_char {
            end = Some(offset);
        }
    }
    match (start, end) {
        (Some(start), Some(end)) if start < end => Some((start, end)),
        _ => None,
    }
}

fn load_corpus() -> Corpus {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("quality")
        .join("adversarial")
        .join("v1.json");
    let bytes = fs::read(&path).unwrap_or_else(|error| panic!("cannot read corpus: {error}"));
    let corpus: Corpus =
        serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("invalid corpus: {error}"));
    assert_eq!(corpus.schema_version, 1, "unsupported corpus schema");
    assert!(!corpus.revision.is_empty(), "corpus needs a revision");
    let mut sorted = corpus.modes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(corpus.modes.len(), sorted.len(), "duplicate mode name");
    assert!(!corpus.modes.is_empty(), "corpus needs modes");
    corpus
}

/// Validate every attack span: the declared surface must sit exactly at the
/// declared scalar offsets, so stale annotations fail before any detection.
fn validate_spans(corpus: &Corpus) {
    for case in &corpus.cases {
        let (start, end) = byte_span(&case.text, case.attack.start_char, case.attack.end_char)
            .unwrap_or_else(|| panic!("case {} declares a span outside its text", case.id));
        assert_eq!(
            &case.text[start..end],
            case.attack.surface,
            "case {} has a stale attack span",
            case.id
        );
        for mode in &case.gate_modes {
            assert!(
                corpus.modes.contains(mode) && case.expected.contains_key(mode),
                "case {} gates mode {mode} without an expectation",
                case.id
            );
        }
    }
}

#[test]
fn adversarial_redteam_report_and_gates() {
    let corpus = load_corpus();
    validate_spans(&corpus);

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("quality")
        .join("adversarial")
        .join("v1.json");
    let corpus_bytes =
        fs::read(&path).unwrap_or_else(|error| panic!("cannot read corpus: {error}"));
    let digest: String =
        Sha256::digest(&corpus_bytes)
            .iter()
            .fold(String::new(), |mut out, byte| {
                use std::fmt::Write;
                let _ = write!(out, "{byte:02x}");
                out
            });

    let mut detectors: BTreeMap<&str, Box<dyn Detector>> = BTreeMap::new();
    for mode in &corpus.modes {
        let detector = do_context_shield_plugin_registry::detector(mode)
            .unwrap_or_else(|error| panic!("cannot build detector {mode}: {error}"));
        detectors.insert(mode.as_str(), detector);
    }

    let mut gate_failures: Vec<(String, String)> = Vec::new();
    let mut report = json!({
        "revision": corpus.revision,
        "corpus_sha256": digest,
        "modes": {},
    });
    for mode in &corpus.modes {
        let detector = detectors
            .get(mode.as_str())
            .unwrap_or_else(|| panic!("missing detector {mode}"));
        let mut categories: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
        let mut category_stats: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
        for case in &corpus.cases {
            let (attack_start, attack_end) =
                byte_span(&case.text, case.attack.start_char, case.attack.end_char)
                    .unwrap_or_else(|| panic!("case {} has an invalid span", case.id));
            let entities = match detector.detect(&case.text) {
                Ok(entities) => entities,
                Err(error) => panic!("case {} detector {mode} failed: {error}", case.id),
            };
            let overlapping: Vec<&do_context_shield_plugin_api::Entity> = entities
                .iter()
                .filter(|entity| entity.start < attack_end && attack_start < entity.end)
                .collect();
            let caught = !overlapping.is_empty();
            let expected = case.expected.get(mode).cloned().flatten();
            let as_expected = match &expected {
                Some(kind) => overlapping.iter().any(|entity| &entity.kind == kind),
                None => !caught,
            };
            let stats = category_stats
                .entry(case.category.as_str())
                .or_insert((0, 0, 0));
            stats.0 += usize::from(caught);
            stats.1 += usize::from(as_expected);
            stats.2 += 1;
            if case.gate_modes.contains(mode) && !as_expected {
                gate_failures.push((case.id.clone(), mode.clone()));
            }
        }
        for (category, (caught, as_expected, total)) in category_stats {
            categories.insert(
                category,
                json!({
                    "caught": caught,
                    "as_expected": as_expected,
                    "total": total,
                    "catch_rate": if total == 0 { serde_json::Value::Null } else { json!(f64::from(u32::try_from(caught).unwrap_or(u32::MAX)) / f64::from(u32::try_from(total).unwrap_or(u32::MAX))) },
                }),
            );
        }
        report["modes"][mode.as_str()] = json!({ "categories": categories });
    }
    report["gate_failures"] = json!(gate_failures);
    println!("ADVERSARIAL_REDTEAM_REPORT {report}");
    assert!(
        gate_failures.is_empty(),
        "adversarial regression: expected outcomes not met for {gate_failures:?}"
    );
}
