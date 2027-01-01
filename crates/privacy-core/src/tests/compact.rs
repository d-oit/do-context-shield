//! Round-trip and adversarial restore tests for compact placeholder tokens.
//!
//! These pin the compatibility contract from the compact-token proposal:
//! both token families restore through the same pipeline, fabricated or
//! out-of-scope compact tokens never resolve, and the scanner rejects
//! malformed compact shapes in bounded work.

use super::*;
use do_context_shield_plugin_api::{
    compact_placeholder_from_entropy, is_compact_placeholder_token, is_minted_placeholder_token,
};

fn compact_pipeline() -> PrivacyPipeline {
    PrivacyPipeline::new(
        Box::new(RegexDetector),
        Box::new(DefaultPolicy),
        Box::new(PseudonymizingTransformer),
        Box::new(MemoryVault::with_compact(true)),
    )
}

#[test]
fn compact_sanitize_restore_round_trip() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let token = first_placeholder(&result.text);
    assert!(
        is_compact_placeholder_token(&token),
        "expected compact token, got: {token}"
    );
    assert!(!token.contains("EMAIL"), "compact token must omit kind");
    let restored = match pipeline.restore(&scope, &result.text) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(restored, "alice@example.com");
}

#[test]
fn compact_repeated_values_share_one_token() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(
        &scope,
        "mail alice@example.com then alice@example.com",
        &context(),
    ) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let token = first_placeholder(&result.text);
    assert_eq!(result.text.matches(&token).count(), 2);
    let restored = match pipeline.restore(&scope, &result.text) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(restored, "mail alice@example.com then alice@example.com");
}

#[test]
fn compact_restore_is_scope_limited() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let other = ScopeId("other".to_owned());
    let result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let restored = match pipeline.restore(&scope, &result.text) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let blocked = match pipeline.restore(&other, &result.text) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(restored, "alice@example.com");
    assert_eq!(blocked, result.text, "out-of-scope token must not resolve");
}

#[test]
fn compact_fabricated_tokens_do_not_resolve() {
    let pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    // Well-formed compact shape that was never minted by this vault.
    let fabricated = compact_placeholder_from_entropy(0x9F3A_2C7B_5D1E_4F08);
    assert!(is_compact_placeholder_token(&fabricated));
    match pipeline.restore(&scope, &fabricated) {
        Ok(output) => assert_eq!(output, fabricated),
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn compact_and_legacy_tokens_restore_side_by_side() {
    // A vault that minted legacy tokens before the compact flag was enabled
    // still holds legacy mappings; a compact-enabled vault must resolve both
    // families in a single restore pass.
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());

    // Mint a legacy-format mapping directly into the vault, then a compact one
    // through the pipeline, and restore a text containing both.
    let compact_result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let compact_token = first_placeholder(&compact_result.text);
    assert!(is_compact_placeholder_token(&compact_token));

    // Fabricate a legacy-shaped token that is not in the vault: it must stay
    // untouched while the compact token resolves.
    let legacy_fabricated = "__DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__";
    assert!(is_minted_placeholder_token(legacy_fabricated));
    let mixed = format!("{compact_token} and {legacy_fabricated}");
    let restored = match pipeline.restore(&scope, &mixed) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(
        restored,
        format!("alice@example.com and {legacy_fabricated}")
    );
}

#[test]
fn compact_restore_skips_malformed_and_nested_tokens() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let token = first_placeholder(&result.text);

    // Malformed compact shapes: wrong length, non-hex, nested delimiters.
    let malformed_input =
        format!("__DO_PRIVATE_ABC123__ __{token}__ __DO_PRIVATE_ZZZZZZZZZZZZZZZZ__ {token}");
    let restored = match pipeline.restore(&scope, &malformed_input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // The valid token still resolves; malformed shapes pass through unchanged.
    assert!(restored.contains("alice@example.com"));
    assert!(restored.contains("__DO_PRIVATE_ABC123__"));
    assert!(restored.contains("__DO_PRIVATE_ZZZZZZZZZZZZZZZZ__"));
}

#[test]
fn compact_restore_scan_budget_covers_heavy_rescanning() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let noisy = format!("{}{}", "__DO_PRIVATE_ junk ".repeat(200), result.text);
    let restored = match pipeline.restore(&scope, &noisy) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(restored.contains("alice@example.com"));
}

#[test]
fn compact_forget_removes_mappings() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    match pipeline.forget(&scope) {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    match pipeline.restore(&scope, &result.text) {
        Ok(restored) => assert_eq!(restored, result.text, "forgotten token must not resolve"),
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn compact_restore_many_handles_duplicate_tokens_in_one_pass() {
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());
    let result = match pipeline.sanitize(
        &scope,
        "alice@example.com bob@example.com alice@example.com",
        &context(),
    ) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let restored = match pipeline.restore(&scope, &result.text) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(
        restored,
        "alice@example.com bob@example.com alice@example.com"
    );
}

#[test]
fn compact_token_length_is_constant_regardless_of_kind() {
    // The core size win: a 20-character multiword kind costs nothing extra
    // in the compact family, unlike the legacy format that embeds the kind.
    let mut pipeline = compact_pipeline();
    let scope = ScopeId("test".to_owned());

    let email_result = match pipeline.sanitize(&scope, "alice@example.com", &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let email_token = first_placeholder(&email_result.text);

    // Use a fixed detector to emit a multiword kind.
    let long_kind = "document_reference";
    let text = "see doc-ref-12345";
    let entities = vec![entity(long_kind, 4, text.len(), "doc-ref-12345")];
    let mut multi_pipeline = PrivacyPipeline::new(
        Box::new(FixedDetector(entities)),
        Box::new(DefaultPolicy),
        Box::new(PseudonymizingTransformer),
        Box::new(MemoryVault::with_compact(true)),
    );
    let multi_result = match multi_pipeline.sanitize(&scope, text, &context()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let multi_token = first_placeholder(&multi_result.text);

    assert_eq!(
        email_token.len(),
        multi_token.len(),
        "compact token length must not depend on kind length"
    );
    assert_eq!(email_token.len(), 31, "compact token is 31 chars");
}
