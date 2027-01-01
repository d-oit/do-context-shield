//! Tests for compact token minting in `JsonVault`.

use super::*;
use do_context_shield_plugin_api::{is_compact_placeholder_token, is_minted_placeholder_token};

fn scope(id: &str) -> ScopeId {
    ScopeId(id.to_owned())
}

#[test]
fn compact_mints_compact_tokens() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-mint");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    assert!(
        is_compact_placeholder_token(&mapping.token),
        "expected compact token, got: {}",
        mapping.token
    );
    assert!(
        !is_minted_placeholder_token(&mapping.token),
        "compact token should not match legacy format"
    );
}

#[test]
fn compact_resolves_compact_tokens() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-resolve");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    assert_eq!(
        resolved(&vault, &session, &mapping.token),
        Some(mapping.clone())
    );
}

#[test]
fn compact_same_value_same_token() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-stable");
    let first = stored(&mut vault, &session, "email", "alice@example.com");
    let second = stored(&mut vault, &session, "email", "alice@example.com");
    assert_eq!(first.token, second.token);
}

#[test]
fn compact_different_values_distinct_tokens() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-distinct");
    let a = stored(&mut vault, &session, "email", "alice@example.com");
    let b = stored(&mut vault, &session, "email", "bob@example.com");
    assert_ne!(a.token, b.token);
}

#[test]
fn compact_persists_across_reopen() {
    let path = temp_path();
    let session = scope("compact-persist");
    let token = {
        let mut vault = open(&path).with_compact(true);
        let mapping = stored(&mut vault, &session, "email", "alice@example.com");
        mapping.token.clone()
    };
    // Reopen with compact enabled — the stored compact token must resolve.
    let vault = open(&path).with_compact(true);
    let mapping = resolved(&vault, &session, &token);
    assert!(mapping.is_some(), "compact token must resolve after reopen");
    assert_eq!(
        mapping.unwrap_or_else(|| panic!("missing")).original,
        "alice@example.com"
    );
}

#[test]
fn legacy_vault_resolves_compact_tokens() {
    let path = temp_path();
    let session = scope("compact-cross");
    let token = {
        let mut vault = open(&path).with_compact(true);
        stored(&mut vault, &session, "email", "alice@example.com").token
    };
    // Open WITHOUT compact — resolution must still work (format-agnostic).
    let vault = open(&path);
    assert!(
        resolved(&vault, &session, &token).is_some(),
        "legacy-mode vault must resolve compact tokens"
    );
}

#[test]
fn compact_vault_resolves_legacy_tokens() {
    let path = temp_path();
    let session = scope("compact-legacy");
    let token = {
        let mut vault = open(&path);
        stored(&mut vault, &session, "email", "alice@example.com").token
    };
    // Open WITH compact — resolution must still work for legacy tokens.
    let vault = open(&path).with_compact(true);
    assert!(
        resolved(&vault, &session, &token).is_some(),
        "compact-mode vault must resolve legacy tokens"
    );
}

#[test]
fn compact_batch_insert_uses_compact_tokens() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-batch");
    let items = [("email", "alice@example.com"), ("phone", "555-1234")];
    let mappings = match vault.get_or_insert_many(&session, &items) {
        Ok(mappings) => mappings,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(mappings.len(), 2);
    for mapping in &mappings {
        assert!(
            is_compact_placeholder_token(&mapping.token),
            "batch item must use compact format: {}",
            mapping.token
        );
    }
}

#[test]
fn compact_default_is_legacy() {
    let path = temp_path();
    let mut vault = open(&path);
    let session = scope("compact-default");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    assert!(
        is_minted_placeholder_token(&mapping.token),
        "default must mint legacy tokens: {}",
        mapping.token
    );
    assert!(
        !is_compact_placeholder_token(&mapping.token),
        "default must not mint compact tokens"
    );
}

#[test]
fn compact_scope_isolation() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let scope_a = scope("compact-scope-a");
    let scope_b = scope("compact-scope-b");
    let mapping_a = stored(&mut vault, &scope_a, "email", "alice@example.com");
    // Same value in a different scope must not resolve.
    assert_eq!(resolved(&vault, &scope_b, &mapping_a.token), None);
}

#[test]
fn compact_collision_retries_with_fresh_entropy() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-collision-retry");
    let existing = stored(&mut vault, &session, "email", "alice@example.com");

    let colliding = existing.token.clone();
    let fresh = do_context_shield_plugin_api::compact_placeholder_from_entropy(0xDEAD_BEEF);
    let mut candidates = vec![colliding, fresh.clone()].into_iter();
    let minted = match vault.mint_compact_unique_locked(&session, || {
        candidates
            .next()
            .ok_or_else(|| VaultError::Message("test entropy exhausted".to_owned()))
    }) {
        Ok(token) => token,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(
        minted, fresh,
        "retry must return the non-colliding candidate"
    );
}

#[test]
fn compact_collision_retry_limit_is_bounded() {
    let path = temp_path();
    let mut vault = open(&path).with_compact(true);
    let session = scope("compact-collision-limit");
    let existing = stored(&mut vault, &session, "email", "alice@example.com");

    let colliding = existing.token.clone();
    let result = vault.mint_compact_unique_locked(&session, || Ok(colliding.clone()));
    match result {
        Err(VaultError::Message(message)) => {
            assert!(
                message.contains("collision retry limit"),
                "unexpected error: {message}"
            );
        }
        other => panic!("expected collision limit error, got {other:?}"),
    }
}
