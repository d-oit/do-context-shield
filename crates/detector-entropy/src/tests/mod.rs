use super::*;

/// Build a synthetic high-entropy secret of `len` mixed characters so no
/// secret-like literal is committed and the run does not collide with a
/// known regex shape.
fn secret(len: usize) -> String {
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    (0..len)
        .map(|index| alphabet[(index * 7 + 11) % alphabet.len()] as char)
        .collect()
}

#[test]
fn context_path_detects_unknown_credential_shape() {
    let key = secret(24);
    let input = format!("api_key = {key}");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "generic_secret");
    assert_eq!(entities[0].value, key);
    assert!(entities[0].confidence >= 0.85);
}

#[test]
fn keyword_far_away_does_not_admit_a_short_run() {
    let key = secret(24);
    let filler = "a plain sentence with nothing relevant in it at all here";
    let input = format!("token {filler} {key}");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn standalone_path_detects_a_context_free_blob() {
    let key = secret(48);
    let input = format!("leading text {key} trailing text");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].value, key);
    assert![(entities[0].confidence - 0.70).abs() < f32::EPSILON];
}

#[test]
fn plain_prose_is_not_detected() {
    let input =
        "the internalization of the documentation follows the standard pattern of the project";
    let entities = match EntropyDetector.detect(input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn hash_shaped_hex_run_is_not_detected_without_context() {
    let hash = "3f79bb7b435b05321651daefd374cdc681dc06faa65e3749";
    let input = format!("digest {hash} digest");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn hash_shaped_hex_run_with_keyword_is_detected() {
    let hash = "3f79bb7b435b05321651daefd374cdc681dc06faa65e3749";
    let input = format!("password = {hash}");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "generic_secret");
}

#[test]
fn pure_digit_and_pure_letter_runs_are_skipped() {
    let digits = "1234567890123456789012345678901234567890";
    let letters = "abcdefghij";
    let input = format!("password = {digits} and {letters} done");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn short_runs_are_skipped_even_with_keyword() {
    let input = format!("key = {}", "abcdef123456");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn placeholder_tokens_are_never_detected() {
    let placeholder = "__DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__";
    let input = format!("vault_key_file = {placeholder}");
    let entities = match EntropyDetector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn empty_input_is_accepted() {
    let entities = match EntropyDetector.detect("") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty());
}

#[test]
fn reported_kind_is_a_secret_kind() {
    assert!(do_context_shield_plugin_api::is_secret_kind(KIND));
}
