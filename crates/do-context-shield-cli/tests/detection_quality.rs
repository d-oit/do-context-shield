//! Reproducible detector-quality reports over the synthetic versioned corpus.
#[path = "detection_quality/support.rs"]
mod support;

use do_context_shield_detector_decode::DecodeDetector;
use do_context_shield_detector_entropy::EntropyDetector;
use do_context_shield_detector_extended::ExtendedDetector;
use do_context_shield_detector_regex::RegexDetector;
use support::{
    Mode, decode_identity, entropy_identity, evaluate, extended_identity, load_corpus,
    print_report, regex_identity,
};

#[test]
fn regex_corpus_report_is_deterministic_and_gates_regressions() {
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    let detector = RegexDetector;
    let identity = regex_identity();
    let report = match evaluate(&detector, Mode::Regex, &corpus, identity) {
        Ok(value) => value,
        Err(error) => panic!("regex quality evaluation failed: {error}"),
    };
    let repeated = match evaluate(&detector, Mode::Regex, &corpus, regex_identity()) {
        Ok(value) => value,
        Err(error) => panic!("repeated regex quality evaluation failed: {error}"),
    };
    print_report(&report);
    assert_eq!(
        report, repeated,
        "same detector and corpus must be deterministic"
    );
    assert!(
        report.deterministic_gate_failures.is_empty(),
        "regex quality gate failed for cases: {:?}",
        report.deterministic_gate_failures
    );
    assert!(report.false_negatives.iter().any(|finding| {
        finding.case_id == "credential_glued_only_known_gap"
            && finding.manual_review_priority.as_deref() == Some("credential")
    }));
    let serialized = match serde_json::to_string(&report) {
        Ok(value) => value,
        Err(error) => panic!("quality report serialization failed: {error}"),
    };
    let value: serde_json::Value = match serde_json::from_str(&serialized) {
        Ok(value) => value,
        Err(error) => panic!("quality report JSON parsing failed: {error}"),
    };
    for case in &corpus.cases {
        assert!(
            !report_contains_string(&value, &case.text),
            "report leaked text from case {}",
            case.id
        );
        for entity in &case.entities {
            assert!(
                !report_contains_string(&value, &entity.surface),
                "report leaked an annotated surface from case {}",
                case.id
            );
        }
    }
    for field in ["text", "surface", "value"] {
        assert!(
            !report_contains_key(&value, field),
            "quality report must not contain a `{field}` field"
        );
    }
}

#[test]
fn every_local_mode_gates_a_positive_and_a_negative_case() {
    // A gate matrix with only positives pins recall but says nothing about
    // false positives; only negatives say nothing about recall. Each local
    // mode needs both, or a report can look clean while one side is ungraded.
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    for mode in [Mode::Regex, Mode::Decode, Mode::Entropy, Mode::Extended] {
        let gated: Vec<&support::Case> = corpus
            .cases
            .iter()
            .filter(|case| case.gate_modes.contains(&mode))
            .collect();
        assert!(
            gated.iter().any(|case| case
                .entities
                .iter()
                .any(|entity| entity.modes.contains(&mode))),
            "{mode:?} gates no case that expects a finding"
        );
        assert!(
            gated.iter().any(|case| !case
                .entities
                .iter()
                .any(|entity| entity.modes.contains(&mode))),
            "{mode:?} gates no case that expects no finding"
        );
    }
}

#[test]
fn decode_corpus_report_is_deterministic_and_finds_the_encoded_credential() {
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    let decode = DecodeDetector::new(Box::new(RegexDetector));
    let identity = decode_identity();
    let report = match evaluate(&decode, Mode::Decode, &corpus, identity.clone()) {
        Ok(value) => value,
        Err(error) => panic!("decode quality evaluation failed: {error}"),
    };
    let repeated = match evaluate(&decode, Mode::Decode, &corpus, identity) {
        Ok(value) => value,
        Err(error) => panic!("repeated decode quality evaluation failed: {error}"),
    };
    print_report(&report);
    assert_eq!(
        report, repeated,
        "same detector and corpus must be deterministic"
    );
    assert!(
        report.deterministic_gate_failures.is_empty(),
        "decode quality gate failed for cases: {:?}",
        report.deterministic_gate_failures
    );
    assert!(
        !report
            .false_negatives
            .iter()
            .any(|finding| finding.case_id == "encoded_api_credential_base64"),
        "decode must report the single-level encoded credential"
    );
}

#[test]
fn entropy_corpus_report_is_deterministic_and_finds_the_unlabelled_token() {
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    let entropy = EntropyDetector;
    let identity = entropy_identity();
    let report = match evaluate(&entropy, Mode::Entropy, &corpus, identity.clone()) {
        Ok(value) => value,
        Err(error) => panic!("entropy quality evaluation failed: {error}"),
    };
    let repeated = match evaluate(&entropy, Mode::Entropy, &corpus, identity) {
        Ok(value) => value,
        Err(error) => panic!("repeated entropy quality evaluation failed: {error}"),
    };
    print_report(&report);
    assert_eq!(
        report, repeated,
        "same detector and corpus must be deterministic"
    );
    assert!(
        report.deterministic_gate_failures.is_empty(),
        "entropy quality gate failed for cases: {:?}",
        report.deterministic_gate_failures
    );
    assert!(
        !report
            .false_negatives
            .iter()
            .any(|finding| finding.case_id == "entropy_standalone_unlabelled_token"),
        "entropy must report the standalone high-entropy token"
    );
}

#[test]
fn extended_corpus_report_is_deterministic_and_keeps_regex_coverage() {
    // The extended preset is a superset of the default regex selection: it
    // reports everything regex reports, plus encoded forms and high-entropy
    // credential shapes. Scoring it on the same labels makes a lost regex span
    // or a duplicate prediction visible instead of assumed.
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    let extended = ExtendedDetector::new();
    let identity = extended_identity();
    let report = match evaluate(&extended, Mode::Extended, &corpus, identity.clone()) {
        Ok(value) => value,
        Err(error) => panic!("extended quality evaluation failed: {error}"),
    };
    let repeated = match evaluate(&extended, Mode::Extended, &corpus, identity) {
        Ok(value) => value,
        Err(error) => panic!("repeated extended quality evaluation failed: {error}"),
    };
    print_report(&report);
    assert_eq!(
        report, repeated,
        "same detector and corpus must be deterministic"
    );
    assert!(
        report.deterministic_gate_failures.is_empty(),
        "extended quality gate failed for cases: {:?}",
        report.deterministic_gate_failures
    );

    // Compare against the regex run over the same labels: the preset may add
    // findings, but it must not lose a regex true positive or report a lower
    // recall on the labeled entities.
    let regex = match evaluate(&RegexDetector, Mode::Regex, &corpus, regex_identity()) {
        Ok(value) => value,
        Err(error) => panic!("regex quality evaluation failed: {error}"),
    };
    assert!(
        report.true_positives() >= regex.true_positives(),
        "extended found {} labeled entities, regex found {}",
        report.true_positives(),
        regex.true_positives()
    );
    assert!(
        report.recall() >= regex.recall(),
        "extended recall {:?} is below regex recall {:?}",
        report.recall(),
        regex.recall()
    );
    // The preset adds encoded and entropy coverage; on this corpus it must not
    // add a false positive over the default selection.
    assert!(
        report.false_positives() <= regex.false_positives(),
        "extended reported {} false positives, regex reported {}",
        report.false_positives(),
        regex.false_positives()
    );
}

fn report_contains_string(value: &serde_json::Value, sought: &str) -> bool {
    match value {
        serde_json::Value::String(value) => value == sought,
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| report_contains_string(value, sought)),
        serde_json::Value::Object(values) => values
            .values()
            .any(|value| report_contains_string(value, sought)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

fn report_contains_key(value: &serde_json::Value, sought: &str) -> bool {
    match value {
        serde_json::Value::Object(values) => values
            .iter()
            .any(|(key, value)| key == sought || report_contains_key(value, sought)),
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| report_contains_key(value, sought)),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => false,
    }
}

#[cfg(feature = "gliner2")]
#[test]
fn local_model_reports_run_only_when_explicitly_configured() {
    use do_context_shield_detector_gliner2::{Gliner2Config, Gliner2Detector};
    use do_context_shield_detector_hybrid::HybridDetector;
    use support::{model_identity, optional_model_setup};

    let setup = match optional_model_setup() {
        Ok(Some(value)) => value,
        Ok(None) => {
            eprintln!(
                "model quality evaluation skipped; set DO_CONTEXT_SHIELD_QUALITY_MODEL_DIR, \
                 DO_CONTEXT_SHIELD_QUALITY_MODEL_VERSION, and ORT_DYLIB_PATH to use a local model"
            );
            return;
        }
        Err(error) => panic!("invalid local model quality setup: {error}"),
    };
    let corpus = match load_corpus() {
        Ok(value) => value,
        Err(error) => panic!("invalid quality corpus: {error}"),
    };
    let config = Gliner2Config::with_model_dir(setup.model_dir.clone())
        .with_limits(do_context_shield_detector_gliner2::DEFAULT_MAX_TOKENS, 1);
    let gliner = Gliner2Detector::new(config);
    let gliner_identity = match model_identity(Mode::Gliner2, &setup) {
        Ok(value) => value,
        Err(error) => panic!("cannot identify local model: {error}"),
    };
    let gliner_report = match evaluate(&gliner, Mode::Gliner2, &corpus, gliner_identity.clone()) {
        Ok(value) => value,
        Err(error) => panic!("GLiNER2 quality evaluation failed: {error}"),
    };
    let gliner_repeat = match evaluate(&gliner, Mode::Gliner2, &corpus, gliner_identity) {
        Ok(value) => value,
        Err(error) => panic!("repeated GLiNER2 quality evaluation failed: {error}"),
    };
    assert_eq!(
        gliner_report, gliner_repeat,
        "GLiNER2 evaluation must be deterministic"
    );
    print_report(&gliner_report);

    let hybrid = HybridDetector::new(Box::new(RegexDetector), Box::new(gliner));
    let hybrid_identity = match model_identity(Mode::Hybrid, &setup) {
        Ok(value) => value,
        Err(error) => panic!("cannot identify local model: {error}"),
    };
    let hybrid_report = match evaluate(&hybrid, Mode::Hybrid, &corpus, hybrid_identity.clone()) {
        Ok(value) => value,
        Err(error) => panic!("hybrid quality evaluation failed: {error}"),
    };
    let hybrid_repeat = match evaluate(&hybrid, Mode::Hybrid, &corpus, hybrid_identity) {
        Ok(value) => value,
        Err(error) => panic!("repeated hybrid quality evaluation failed: {error}"),
    };
    assert_eq!(
        hybrid_report, hybrid_repeat,
        "hybrid evaluation must be deterministic"
    );
    print_report(&hybrid_report);
}

#[cfg(not(feature = "gliner2"))]
#[test]
fn model_quality_requires_opt_in_feature() {
    assert!(
        std::env::var_os("DO_CONTEXT_SHIELD_QUALITY_MODEL_DIR").is_none(),
        "model evaluation needs `--features gliner2`; it never downloads a model"
    );
}
